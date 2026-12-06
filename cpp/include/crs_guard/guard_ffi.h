#pragma once

#include <stdint.h>

#ifdef _WIN32
  #ifdef CRS_GUARD_FFI_EXPORTS
    #define CRS_GUARD_API __declspec(dllexport)
  #else
    #define CRS_GUARD_API __declspec(dllimport)
  #endif
#else
  #define CRS_GUARD_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct CrsGuardHandle CrsGuardHandle;

CRS_GUARD_API CrsGuardHandle* crs_guard_create(const char* config_json);

CRS_GUARD_API char* crs_guard_authorize_file(
    CrsGuardHandle* handle,
    const char* scope_file_path,
    const char* request_json);

CRS_GUARD_API char* crs_guard_authorize_json(
    CrsGuardHandle* handle,
    const char* raw_scope_json,
    const char* request_json,
    int64_t current_epoch_seconds);

CRS_GUARD_API char* crs_guard_verify_audit_chain(CrsGuardHandle* handle);

CRS_GUARD_API void crs_guard_free_string(char* str);

CRS_GUARD_API void crs_guard_destroy(CrsGuardHandle* handle);

#ifdef __cplusplus
}
#endif
