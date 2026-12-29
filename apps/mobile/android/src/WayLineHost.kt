package dev.wayline.app

import android.app.Activity
import android.app.Application
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import com.longbridge.nsh.NshView
import java.util.concurrent.Executors

class MainActivity : Activity() {
    private lateinit var ui: NshView

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val host = application as WayLineHost
        ui = NshView(this)
        ui.handle("wayline.vpn") { data, reply ->
            if (data is String) host.dispatch(data) { reply.resolve(it) }
            else reply.reject("Expected a control message")
        }
        setContentView(ui)
        check(ui.loadAssetBundle("nsh"))
    }

    override fun onDestroy() {
        ui.destroy()
        super.onDestroy()
    }
}

class WayLineHost : Application() {
    private val main = Handler(Looper.getMainLooper())
    private val commands = Executors.newSingleThreadExecutor()
    private var starting: ((String?) -> Unit)? = null
    private var stopping: ((String?) -> Unit)? = null
    @Volatile private var active: WayLineVpn? = null

    fun dispatch(message: String, reply: (String?) -> Unit) {
        when (message) {
            "connected" -> reply((active != null).toString())
            "start" -> {
                if (stopping != null) return reply(null)
                if (active != null) return reply("ok")
                if (starting != null) return reply(null)
                starting = reply
                try {
                    startActivity(Intent(this, ConsentActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                } catch (_: RuntimeException) { completeStart(false) }
            }
            "stop" -> {
                if (starting != null || stopping != null) return reply(null)
                if (active == null) return reply("ok")
                stopping = reply
                if (!stopService(Intent(this, WayLineVpn::class.java))) {
                    stopping = null
                    reply(null)
                }
            }
            else -> {
                val service = active ?: return reply(null)
                commands.execute {
                    reply(runCatching { service.request(message) }.getOrNull())
                }
            }
        }
    }

    fun completeStart(success: Boolean) {
        val reply = starting
        starting = null
        reply?.invoke(if (success) "ok" else null)
    }

    fun started(service: WayLineVpn) {
        commands.execute {
            val ready = runCatching {
                service.request("""{"v":1,"op":"summary"}""").contains("\"engine\":\"running\"")
            }.getOrDefault(false)
            main.post {
                if (!service.available()) return@post
                if (ready) active = service else service.stopSelf()
                completeStart(active === service)
            }
        }
    }

    fun stopped(service: WayLineVpn) {
        if (active === service) {
            active = null
            val done = stopping
            stopping = null
            done?.invoke("ok")
        } else if (active == null) {
            completeStart(false)
        }
    }
}

class ConsentActivity : Activity() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (state != null) return
        val consent = VpnService.prepare(this)
        if (consent == null) begin() else startActivityForResult(consent, 1)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode == RESULT_OK) begin()
        else {
            (application as WayLineHost).completeStart(false)
            finish()
        }
    }

    private fun begin() {
        try {
            startForegroundService(Intent(this, WayLineVpn::class.java))
        } catch (_: RuntimeException) {
            (application as WayLineHost).completeStart(false)
        }
        finish()
    }
}
