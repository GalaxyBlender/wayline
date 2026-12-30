package dev.wayline.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.LinkProperties
import android.os.Handler
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import java.io.Closeable
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.net.Inet6Address
import kotlin.concurrent.thread

/** The VPN service owns the worker even after the activity closes. */
class WayLineVpn : VpnService() {
    companion object {
        init { System.loadLibrary("wayline_vpn") }
    }
    private external fun run(directory: String, tun: Int, control: Int, owners: Int): Int
    private external fun setDns(addresses: String)
    private val connectivity by lazy { checkNotNull(getSystemService(ConnectivityManager::class.java)) }
    private var underlying: Network? = null
    private var watching = false
    private fun updateDns(properties: LinkProperties?) {
        setDns(properties?.dnsServers.orEmpty().mapNotNull { server ->
            val ip = server.hostAddress?.substringBefore('%') ?: return@mapNotNull null
            if (server is Inet6Address && server.scopeId > 0) "$ip%${server.scopeId}" else ip
        }.joinToString(" "))
    }
    // Our UID is excluded, so the default network here is the physical uplink.
    private val networks = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            if (!watching) return
            underlying = network
            updateDns(null)
            setUnderlyingNetworks(arrayOf(network))
        }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            if (watching && network == underlying) updateDns(properties)
        }
        override fun onLost(network: Network) {
            if (!watching || network != underlying) return
            underlying = null
            updateDns(null)
            setUnderlyingNetworks(null)
        }
    }
    private var worker: Thread? = null
    @Volatile private var control: Channel? = null

    private class Channel(private val socket: ParcelFileDescriptor) : Closeable {
        private val reader = FileInputStream(socket.fileDescriptor).bufferedReader()
        private val writer = FileOutputStream(socket.fileDescriptor).bufferedWriter()
        @Synchronized fun request(message: String): String {
            require('\n' !in message && message.toByteArray().size < 3_000_000)
            writer.write(message)
            writer.newLine()
            writer.flush()
            return checkNotNull(reader.readLine())
        }
        override fun close() {
            try { Os.shutdown(socket.fileDescriptor, OsConstants.SHUT_RDWR) }
            finally { socket.close() }
        }
    }

    fun available() = control != null
    fun request(message: String) = checkNotNull(control).request(message)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (worker != null) return START_NOT_STICKY
        val notifications = checkNotNull(getSystemService(NotificationManager::class.java))
        notifications.createNotificationChannel(NotificationChannel("vpn", "WayLine", NotificationManager.IMPORTANCE_LOW))
        startForeground(1, Notification.Builder(this, "vpn").setContentTitle("WayLine")
            .setSmallIcon(android.R.drawable.stat_sys_warning).setOngoing(true).build())
        if (Build.VERSION.SDK_INT < 29 || VpnService.prepare(this) != null) {
            stopSelf()
            return START_NOT_STICKY
        }
        val opened = mutableListOf<ParcelFileDescriptor>()
        try {
            underlying = connectivity.activeNetwork
            updateDns(underlying?.let { connectivity.getLinkProperties(it) })
            val (client, server) = ParcelFileDescriptor.createSocketPair().also { opened.addAll(it) }
            val (queries, resolver) = ParcelFileDescriptor.createSocketPair().also { opened.addAll(it) }
            val tun = checkNotNull(Builder().setSession("WayLine").setMtu(1500)
                .addAddress("10.73.0.1", 32).addAddress("fd73::1", 128)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
                .addDnsServer("10.73.0.2").addDnsServer("fd73::2")
                // Both outbound cores, DNS, probes and updates run under our UID.
                .addDisallowedApplication(packageName).establish())
            opened.add(tun)
            connectivity.registerDefaultNetworkCallback(networks, Handler(mainLooper))
            watching = true
            control = Channel(client)
            thread(name = "WayLine owners") { serveOwners(resolver) }
            worker = thread(name = "WayLine runtime") {
                try {
                    run(filesDir.absolutePath, tun.detachFd(), server.detachFd(), queries.detachFd())
                } finally {
                    stopSelf()
                }
            }
        } catch (_: Exception) {
            control = null
            opened.forEach { runCatching { it.close() } }
            stopSelf()
            return START_NOT_STICKY
        }
        (application as WayLineHost).started(this)
        return START_NOT_STICKY
    }

    private fun serveOwners(resolver: ParcelFileDescriptor) {
        resolver.use {
            val input = FileInputStream(it.fileDescriptor).bufferedReader()
            val output = FileOutputStream(it.fileDescriptor).bufferedWriter()
            try {
                while (true) {
                    val line = input.readLine() ?: break
                    output.write(owner(line) ?: "-")
                    output.newLine()
                    output.flush()
                }
            } catch (_: java.io.IOException) {
                // The worker closes this channel on stop or a lookup timeout.
            }
        }
    }

    private fun owner(query: String): String? {
        if (Build.VERSION.SDK_INT < 29) return null
        val (protocol, local, port, remote, destination) = query.split(' ')
        val connectivity = getSystemService(ConnectivityManager::class.java) ?: return null
        val uid = try {
            connectivity.getConnectionOwnerUid(
                protocol.toInt(), InetSocketAddress(local, port.toInt()),
                InetSocketAddress(remote, destination.toInt()))
        } catch (_: SecurityException) { return null }
        if (uid < 0) return null
        val name = packageManager.getPackagesForUid(uid)?.singleOrNull() ?: return null
        // Visibility rules can hide other packages sharing this UID. A shared
        // UID's system name must never stand in for the one visible package.
        if (packageManager.getNameForUid(uid) != name) return null
        return "$uid $name"
    }

    override fun onRevoke() = stopSelf()
    override fun onDestroy() {
        if (watching) {
            watching = false
            connectivity.unregisterNetworkCallback(networks)
        }
        val old = control
        control = null
        try { old?.close() } catch (_: android.system.ErrnoException) {
            // The Rust worker already closed its side.
        }
        val host = application as WayLineHost
        val runtime = worker
        if (runtime == null) host.stopped(this)
        else thread(name = "WayLine shutdown") {
            runtime.join()
            mainExecutor.execute { host.stopped(this) }
        }
        super.onDestroy()
    }
}
