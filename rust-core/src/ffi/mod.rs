//! Direct JNI bridge for Android (`target_os = "android"`).
//!
//! Keeps APK size minimal by avoiding JNA/UniFFI overhead while exposing a clean,
//! non-blocking, bounded command API to Kotlin (`com.xiaomitvremote.bridge.NativeBridge`).

use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jbyteArray, jint};
use jni::{JNIEnv, JavaVM};

use crate::commands::{KeyAction, RemoteKey};
use crate::connection::{
    spawn_connection_manager, CoreCommand, ManagerConfig, RemoteCoreHandle,
};
use crate::security::ClientIdentity;
use crate::storage::DeviceStore;

struct RuntimeState {
    handle: RemoteCoreHandle,
}

static CORE_STATE: OnceLock<Mutex<Option<RuntimeState>>> = OnceLock::new();

fn state_cell() -> &'static Mutex<Option<RuntimeState>> {
    CORE_STATE.get_or_init(|| Mutex::new(None))
}

fn with_handle<F: FnOnce(&RemoteCoreHandle) -> bool>(f: F) -> jboolean {
    let Ok(guard) = state_cell().lock() else {
        return 0;
    };
    match guard.as_ref() {
        Some(st) if f(&st.handle) => 1,
        _ => 0,
    }
}

/// Generates a new RSA-2048 identity (PKCS#8 private key DER + X.509 cert DER)
/// encoded as `[u32 key_len_be][key_der][cert_der]` so Kotlin can encrypt it with
/// Android Keystore before saving to internal storage.
#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeGenerateIdentity(
    env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    let Ok(identity) = ClientIdentity::generate("XiaomiTVRemote") else {
        return std::ptr::null_mut();
    };
    let key = identity.private_key_pkcs8_der();
    let cert = identity.cert_der();
    let mut packed = Vec::with_capacity(4 + key.len() + cert.len());
    packed.extend_from_slice(&(key.len() as u32).to_be_bytes());
    packed.extend_from_slice(key);
    packed.extend_from_slice(cert);

    env.byte_array_from_slice(&packed)
        .map(|arr| arr.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// Initializes the single dedicated Tokio current-thread runtime and `ConnectionManager`.
#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeInit(
    mut env: JNIEnv,
    _class: JClass,
    packed_identity: JByteArray,
    store_json: JString,
    callback: JObject,
) -> jboolean {
    let Ok(packed) = env.convert_byte_array(packed_identity) else {
        return 0;
    };
    if packed.len() < 4 {
        return 0;
    }
    let key_len = u32::from_be_bytes([packed[0], packed[1], packed[2], packed[3]]) as usize;
    if 4 + key_len >= packed.len() {
        return 0;
    }
    let key_der = packed[4..4 + key_len].to_vec();
    let cert_der = packed[4 + key_len..].to_vec();

    let Ok(identity) = ClientIdentity::from_der(key_der, cert_der) else {
        return 0;
    };
    let store_str: String = env
        .get_string(&store_json)
        .map(|s| s.into())
        .unwrap_or_default();
    let initial_store = DeviceStore::from_json(&store_str).unwrap_or_default();

    let Ok(jvm) = env.get_java_vm() else {
        return 0;
    };
    let Ok(callback_ref) = env.new_global_ref(callback) else {
        return 0;
    };

    // Shut down any existing instance cleanly.
    if let Ok(mut guard) = state_cell().lock() {
        if let Some(prev) = guard.take() {
            let _ = prev.handle.try_send(CoreCommand::Shutdown);
        }
    }

    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<RemoteCoreHandle>();
    let identity_arc = Arc::new(identity);

    thread::Builder::new()
        .name("xiaomi-remote-core".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let (handle, mut event_rx) = spawn_connection_manager(
                    identity_arc,
                    initial_store,
                    ManagerConfig::default(),
                );
                let _ = ready_tx.send(handle);

                // Forward serialized JSON events to Kotlin callback without ever blocking main thread.
                while let Some(ev) = event_rx.recv().await {
                    if let Ok(json) = serde_json::to_string(&ev) {
                        dispatch_event_to_kotlin(&jvm, &callback_ref, &json);
                    }
                }
            });
        })
        .ok();

    let Ok(handle) = ready_rx.recv() else {
        return 0;
    };
    if let Ok(mut guard) = state_cell().lock() {
        *guard = Some(RuntimeState { handle });
        return 1;
    }
    0
}

fn dispatch_event_to_kotlin(jvm: &JavaVM, callback_ref: &GlobalRef, json: &str) {
    let Ok(mut env) = jvm.attach_current_thread() else {
        return;
    };
    let Ok(jstr) = env.new_string(json) else {
        return;
    };
    let _ = env.call_method(
        callback_ref.as_obj(),
        "onCoreEvent",
        "(Ljava/lang/String;)V",
        &[JValue::Object(&JObject::from(jstr))],
    );
    if env.exception_check().unwrap_or(false) {
        let _ = env.exception_clear();
    }
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeStartDiscovery(
    _env: JNIEnv,
    _class: JClass,
    window_ms: jint,
) -> jboolean {
    let w = if window_ms > 0 {
        Some(window_ms as u64)
    } else {
        None
    };
    with_handle(|h| h.try_send(CoreCommand::StartDiscovery { window_ms: w }).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeStopDiscovery(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    with_handle(|h| h.try_send(CoreCommand::StopDiscovery).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeConnect(
    mut env: JNIEnv,
    _class: JClass,
    device_id: JString,
    name: JString,
    ip: JString,
) -> jboolean {
    let id_str = get_optional_string(&mut env, &device_id);
    let name_str = get_optional_string(&mut env, &name);
    let Some(ip_str) = get_optional_string(&mut env, &ip) else {
        return 0;
    };
    with_handle(|h| {
        h.try_send(CoreCommand::ConnectDevice {
            device_id: id_str,
            name: name_str,
            ip: ip_str,
            custom_ports: None,
        })
        .is_ok()
    })
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeStartPairing(
    mut env: JNIEnv,
    _class: JClass,
    device_id: JString,
    name: JString,
    ip: JString,
) -> jboolean {
    let id_str = get_optional_string(&mut env, &device_id);
    let name_str = get_optional_string(&mut env, &name);
    let Some(ip_str) = get_optional_string(&mut env, &ip) else {
        return 0;
    };
    with_handle(|h| {
        h.try_send(CoreCommand::StartPairing {
            device_id: id_str,
            name: name_str,
            ip: ip_str,
            pairing_port: None,
        })
        .is_ok()
    })
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeSubmitPairingCode(
    mut env: JNIEnv,
    _class: JClass,
    code: JString,
) -> jboolean {
    let Some(code_str) = get_optional_string(&mut env, &code) else {
        return 0;
    };
    with_handle(|h| h.try_send(CoreCommand::SubmitPairingCode { code: code_str }).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeCancelPairing(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    with_handle(|h| h.try_send(CoreCommand::CancelPairing).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeSendKey(
    mut env: JNIEnv,
    _class: JClass,
    key_name: JString,
    action_name: JString,
) -> jboolean {
    let Some(k_str) = get_optional_string(&mut env, &key_name) else {
        return 0;
    };
    let Some(a_str) = get_optional_string(&mut env, &action_name) else {
        return 0;
    };
    let Ok(key) = serde_json::from_str::<RemoteKey>(&format!("\"{k_str}\"")) else {
        return 0;
    };
    let Ok(action) = serde_json::from_str::<KeyAction>(&format!("\"{a_str}\"")) else {
        return 0;
    };
    with_handle(|h| h.try_send(CoreCommand::SendKey { key, action }).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeSendText(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
) -> jboolean {
    let Some(text_str) = get_optional_string(&mut env, &text) else {
        return 0;
    };
    with_handle(|h| h.try_send(CoreCommand::SendText { text: text_str }).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeDisconnect(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    with_handle(|h| h.try_send(CoreCommand::Disconnect).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeRemoveDevice(
    mut env: JNIEnv,
    _class: JClass,
    device_id: JString,
) -> jboolean {
    let Some(id_str) = get_optional_string(&mut env, &device_id) else {
        return 0;
    };
    with_handle(|h| {
        h.try_send(CoreCommand::RemoveSavedDevice { device_id: id_str })
            .is_ok()
    })
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeUpdatePreferences(
    _env: JNIEnv,
    _class: JClass,
    auto_reconnect_on_launch: jboolean,
    prefer_experimental_milink: jboolean,
) -> jboolean {
    with_handle(|h| {
        h.try_send(CoreCommand::UpdatePreferences {
            auto_reconnect_on_launch: auto_reconnect_on_launch != 0,
            prefer_experimental_milink: prefer_experimental_milink != 0,
        })
        .is_ok()
    })
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeOnAppBackground(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    with_handle(|h| h.try_send(CoreCommand::OnAppBackground).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeOnAppForeground(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    with_handle(|h| h.try_send(CoreCommand::OnAppForeground).is_ok())
}

#[no_mangle]
pub extern "system" fn Java_com_xiaomitvremote_bridge_NativeBridge_nativeShutdown(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    let Ok(mut guard) = state_cell().lock() else {
        return 0;
    };
    if let Some(st) = guard.take() {
        let _ = st.handle.try_send(CoreCommand::Shutdown);
        return 1;
    }
    0
}

fn get_optional_string(env: &mut JNIEnv, jstr: &JString) -> Option<String> {
    if jstr.is_null() {
        return None;
    }
    let val: String = env.get_string(jstr).ok()?.into();
    if val.is_empty() {
        None
    } else {
        Some(val)
    }
}
