#ifndef LUA_SANDBOX_BRIDGE_H
#define LUA_SANDBOX_BRIDGE_H

#include <stdint.h>

const char *run_lua_sandbox_deobfuscator(const char *script_utf8, int32_t max_instructions, int32_t max_time_ms);
void free_lua_sandbox_result(const char *ptr);

#endif
