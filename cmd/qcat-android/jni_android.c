#include <jni.h>
#include <stdlib.h>
#include <string.h>
#include "_cgo_export.h"

#define METHOD(name) Java_com_quantumcat_smokescreen_Bridge_##name
#define MAX_SEED 128

static void wipe(void *p, size_t n) {
    volatile unsigned char *b = p;
    while (n--) *b++ = 0;
}

static void invalid(JNIEnv *env, const char *message) {
    if (!(*env)->ExceptionCheck(env)) {
        jclass type = (*env)->FindClass(env, "java/lang/IllegalArgumentException");
        if (type) (*env)->ThrowNew(env, type, message);
    }
}

static int copySeed(JNIEnv *env, jbyteArray seed, char *out) {
    int n = seed ? (*env)->GetArrayLength(env, seed) : 0;
    if (n <= 0 || n > MAX_SEED) {
        invalid(env, "Invalid device key.");
        return 0;
    }
    (*env)->GetByteArrayRegion(env, seed, 0, n, (jbyte*)out);
    return (*env)->ExceptionCheck(env) ? 0 : n;
}

static jstring text(JNIEnv *env, char *s, const char *error) {
    if (!s) {
        invalid(env, error);
        return NULL;
    }
    jstring result = (*env)->NewStringUTF(env, s);
    free(s);
    return result;
}

JNIEXPORT jbyteArray JNICALL METHOD(generate)(JNIEnv *env, jclass type) {
    char buf[MAX_SEED];
    int n = QGenerate(buf, sizeof(buf));
    if (!n) {
        invalid(env, "Could not create device key.");
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, n);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, n, (jbyte*)buf);
    wipe(buf, sizeof(buf));
    return result;
}

JNIEXPORT jstring JNICALL METHOD(publicPeer)(JNIEnv *env, jclass type, jbyteArray seed) {
    char buf[MAX_SEED];
    int len = copySeed(env, seed, buf);
    char *out = len ? QPublic(buf,len) : NULL;
    wipe(buf, sizeof(buf));
    return text(env,out,"Invalid device key.");
}

JNIEXPORT jstring JNICALL METHOD(importServer)(JNIEnv *env, jclass type, jstring json) {
    const char *s = json ? (*env)->GetStringUTFChars(env, json, NULL) : NULL;
    char *out = s ? QImportServer((char*)s) : NULL;
    if (s) (*env)->ReleaseStringUTFChars(env, json, s);
    return text(env, out, "Choose a valid server .qpeer file.");
}

JNIEXPORT jstring JNICALL METHOD(importServers)(JNIEnv *env, jclass type, jstring json) {
    const char *s = json ? (*env)->GetStringUTFChars(env, json, NULL) : NULL;
    char *out = s ? QImportServers((char*)s) : NULL;
    if (s) (*env)->ReleaseStringUTFChars(env, json, s);
    return text(env, out, "Invalid managed servers.");
}

JNIEXPORT jstring JNICALL METHOD(describe)(JNIEnv *env, jclass type, jstring json) {
    const char *s = json ? (*env)->GetStringUTFChars(env, json, NULL) : NULL;
    char *out = s ? QDescribe((char*)s) : NULL;
    if (s) (*env)->ReleaseStringUTFChars(env, json, s);
    return text(env,out,"Choose 1 to 4 distinct, valid server .qpeer files.");
}

JNIEXPORT jbyteArray JNICALL METHOD(serverQR)(JNIEnv *env, jclass type, jstring peerID, jstring saved) {
    const char *id = peerID ? (*env)->GetStringUTFChars(env, peerID, NULL) : NULL;
    const char *pin = id && saved ? (*env)->GetStringUTFChars(env, saved, NULL) : NULL;
    int length = 0;
    void *png = pin ? QServerQR((char*)id, (char*)pin, &length) : NULL;
    if (pin) (*env)->ReleaseStringUTFChars(env, saved, pin);
    if (id) (*env)->ReleaseStringUTFChars(env, peerID, id);
    if (!png) {
        invalid(env, "Could not verify the registered server keys.");
        return NULL;
    }
    jbyteArray result = (*env)->NewByteArray(env, length);
    if (result) (*env)->SetByteArrayRegion(env, result, 0, length, (jbyte*)png);
    free(png);
    return result;
}

JNIEXPORT jstring JNICALL METHOD(discover)(JNIEnv *env, jclass type, jstring peerID) {
    const char *id = peerID ? (*env)->GetStringUTFChars(env, peerID, NULL) : NULL;
    char *out = id ? QDiscover((char*)id) : NULL;
    if (id) (*env)->ReleaseStringUTFChars(env, peerID, id);
    return text(env, out, "Could not verify a current server registration.");
}

JNIEXPORT jlong JNICALL METHOD(newPairing)(JNIEnv *env, jclass type) {return QNewPairing();}
JNIEXPORT void JNICALL METHOD(requestPairing)(JNIEnv *env, jclass type, jlong id, jbyteArray seed, jstring link) {
    char buf[MAX_SEED];
    int len = copySeed(env, seed, buf);
    const char *s = len && link ? (*env)->GetStringUTFChars(env, link, NULL) : NULL;
    int ok = s && QRequestPairing(id, buf, len, (char*)s);
    wipe(buf, sizeof(buf));
    if (s) (*env)->ReleaseStringUTFChars(env, link, s);
    if (!ok) invalid(env, "Could not start pairing.");
}
JNIEXPORT jstring JNICALL METHOD(pairingCode)(JNIEnv *env, jclass type, jlong id) {
    return text(env, QPairingResult(id, 0), "Could not verify the pairing invitation.");
}
JNIEXPORT jboolean JNICALL METHOD(confirmPairing)(JNIEnv *env, jclass type, jlong id) {
    return QConfirmPairing(id) ? JNI_TRUE : JNI_FALSE;
}
JNIEXPORT jstring JNICALL METHOD(pairingServer)(JNIEnv *env, jclass type, jlong id) {
    return text(env, QPairingResult(id, 1), "Pairing was not approved.");
}
JNIEXPORT void JNICALL METHOD(cancelPairing)(JNIEnv *env, jclass type, jlong id) {QCancelPairing(id);}

// A session keeps only the predicate. Wi-Fi names never cross JNI.
typedef struct {
    JavaVM *vm;
    jobject supplier;
    jmethodID get;
} wifi_check;

static JNIEnv *wifiEnv(JavaVM *vm, int *attached) {
    JNIEnv *env = NULL;
    jint rc = (*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK) return env;
    if (rc != JNI_EDETACHED || (*vm)->AttachCurrentThread(vm, &env, NULL) != JNI_OK) return NULL;
    *attached = 1;
    return env;
}

int qWifiCheck(void *ref) {
    wifi_check *w = ref;
    int attached = 0;
    JNIEnv *env = wifiEnv(w->vm, &attached);
    if (!env) return 0;
    jboolean result = (*env)->CallBooleanMethod(env, w->supplier, w->get);
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
        result = JNI_FALSE;
    }
    if (attached) (*w->vm)->DetachCurrentThread(w->vm);
    return result == JNI_TRUE;
}

void qWifiRelease(void *ref) {
    wifi_check *w = ref;
    int attached = 0;
    JNIEnv *env = wifiEnv(w->vm, &attached);
    if (env) (*env)->DeleteGlobalRef(env, w->supplier);
    if (attached) (*w->vm)->DetachCurrentThread(w->vm);
    free(w);
}

JNIEXPORT jlong JNICALL METHOD(newTimeline)(JNIEnv *env, jclass type) {return QNewTimeline();}
JNIEXPORT void JNICALL METHOD(event)(JNIEnv *env, jclass type, jlong id, jint kind, jint route) {
    QEvent(id, kind, route);
}
JNIEXPORT jstring JNICALL METHOD(timeline)(JNIEnv *env, jclass type, jlong id, jboolean finish) {
    return text(env, QTimeline(id, finish), "Timeline unavailable.");
}

JNIEXPORT jlong JNICALL METHOD(start)(JNIEnv *env, jclass type, jbyteArray seed, jstring json, jstring ip,
                                      jint fd, jlong network, jobject wifi, jlong timeline) {
    wifi_check *w = NULL;
    if (wifi && network) {
        jclass cls = (*env)->GetObjectClass(env, wifi);
        w = calloc(1, sizeof(*w));
        if (!w || !cls || (*env)->GetJavaVM(env, &w->vm) != JNI_OK ||
                !(w->get = (*env)->GetMethodID(env, cls, "getAsBoolean", "()Z")) ||
                !(w->supplier = (*env)->NewGlobalRef(env, wifi))) {
            free(w);
            invalid(env, "Unable to check Wi-Fi.");
            return 0;
        }
    }
    char buf[MAX_SEED];
    int len = copySeed(env, seed, buf);
    const char *s = len && json ? (*env)->GetStringUTFChars(env, json, NULL) : NULL;
    const char *addr = s && ip ? (*env)->GetStringUTFChars(env, ip, NULL) : NULL;
    jlong id = addr ? QStart(buf,len,(char*)s,(char*)addr,fd,network,w,timeline) : 0;
    if (!id && w) qWifiRelease(w);
    wipe(buf, sizeof(buf));
    if (addr) (*env)->ReleaseStringUTFChars(env, ip, addr);
    if (s) (*env)->ReleaseStringUTFChars(env, json, s);
    if (!id) invalid(env, "Unable to start the proxy.");
    return id;
}

JNIEXPORT jint JNICALL METHOD(ready)(JNIEnv *env, jclass type, jlong id) {return QReady(id);}
JNIEXPORT jlong JNICALL METHOD(directCount)(JNIEnv *env, jclass type, jlong id) {return QDirectCount(id);}
JNIEXPORT jboolean JNICALL METHOD(wifiReady)(JNIEnv *env, jclass type, jlong id) {
    return QWiFiReady(id) ? JNI_TRUE : JNI_FALSE;
}
JNIEXPORT jboolean JNICALL METHOD(homeReady)(JNIEnv *env, jclass type, jlong id) {
    return QHomeReady(id) ? JNI_TRUE : JNI_FALSE;
}
JNIEXPORT jstring JNICALL METHOD(diagnostics)(JNIEnv *env, jclass type, jlong id) {
    char *out = QDiagnostics(id);
    return out ? text(env, out, "No diagnostic snapshot.") : NULL;
}
JNIEXPORT jboolean JNICALL METHOD(checkServers)(JNIEnv *env, jclass type, jlong id) {
    return QCheckServers(id) ? JNI_TRUE : JNI_FALSE;
}
JNIEXPORT void JNICALL METHOD(stop)(JNIEnv *env, jclass type, jlong id) {QStop(id);}
