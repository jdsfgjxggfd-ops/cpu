#ifndef LUA_SANDBOX_BRIDGE_H
#define LUA_SANDBOX_BRIDGE_H

#include <stdint.h>

char *rbx_lua_run_sandbox(const char *script_utf8, int max_instructions);
void rbx_lua_free_string(char *ptr);

#endif
