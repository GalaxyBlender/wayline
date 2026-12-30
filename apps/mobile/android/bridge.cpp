#include "../wayline.h"
#include <jni.h>
#include <unistd.h>

extern "C" JNIEXPORT void JNICALL
Java_dev_wayline_app_WayLineVpn_setDns(JNIEnv *env, jobject, jstring addresses) {
    const char *servers = env->GetStringUTFChars(addresses, nullptr);
    if (!servers) return;
    wayline_set_dns(servers);
    env->ReleaseStringUTFChars(addresses, servers);
}

extern "C" JNIEXPORT jint JNICALL
Java_dev_wayline_app_WayLineVpn_run(JNIEnv *env, jobject, jstring path,
                                   jint tun, jint control, jint owners) {
    const char *root = env->GetStringUTFChars(path, nullptr);
    if (!root) {
        close(tun);
        close(control);
        close(owners);
        return -1;
    }
    int result = wayline_run(root, tun, control, owners);
    env->ReleaseStringUTFChars(path, root);
    return result;
}
