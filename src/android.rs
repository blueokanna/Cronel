use std::ffi::c_void;

// Preserve the native entry point used by existing Dart clients.
#[unsafe(no_mangle)]
extern "C" fn cronel_init_android_tls(vm: *mut c_void, context: *mut c_void) -> bool {
    !vm.is_null() && !context.is_null() && crate::system_roots().is_ok()
}
