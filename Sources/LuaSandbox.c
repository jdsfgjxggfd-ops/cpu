#include "lua.h"
#include "lualib.h"
#include "lauxlib.h"

#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <sys/time.h>

const char *run_lua_sandbox_deobfuscator(const char *script_utf8, int32_t max_instructions, int32_t max_time_ms);
void free_lua_sandbox_result(const char *ptr);

#define CONST_HASH_BUCKETS 16384
#define MAX_CAPTURED_CONSTS 1000
#define MAX_CONST_LEN 240

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

static void sb_init(StrBuf *sb) {
    sb->cap = 8192;
    sb->len = 0;
    sb->data = (char *)malloc(sb->cap);
    if (sb->data) sb->data[0] = '\0';
}

static void sb_append_n(StrBuf *sb, const char *s, size_t n) {
    if (!sb->data || !s || n == 0) return;
    if (sb->len + n + 1 > sb->cap) {
        size_t new_cap = sb->cap * 2;
        while (new_cap < sb->len + n + 1) new_cap *= 2;
        char *grown = (char *)realloc(sb->data, new_cap);
        if (!grown) return;
        sb->data = grown;
        sb->cap = new_cap;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static void sb_append(StrBuf *sb, const char *s) {
    if (s) sb_append_n(sb, s, strlen(s));
}

static void sb_append_lua_escaped_utf8(StrBuf *sb, const char *s, size_t n) {
    sb_append_n(sb, "\"", 1);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\\') sb_append_n(sb, "\\\\", 2);
        else if (c == '"') sb_append_n(sb, "\\\"", 2);
        else if (c == '\n') sb_append_n(sb, "\\n", 2);
        else if (c == '\r') sb_append_n(sb, "\\r", 2);
        else if (c == '\t') sb_append_n(sb, "\\t", 2);
        else if (c >= 32 && c != 127) sb_append_n(sb, (const char *)&c, 1);
    }
    sb_append_n(sb, "\"", 1);
}

typedef struct {
    int64_t start_ms;
    int32_t max_time_ms;
    int64_t steps;
    int64_t max_steps;
    int aborted;
    int const_count;
    uint32_t seen_hashes[CONST_HASH_BUCKETS];
    StrBuf const_buf;
} SandboxCtx;

static char SANDBOX_CTX_KEY = 0;

static int64_t now_ms(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (int64_t)tv.tv_sec * 1000LL + (int64_t)(tv.tv_usec / 1000);
}

static uint32_t fnv1a(const char *s, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619u;
    }
    return h == 0 ? 1u : h;
}

static int is_valid_printable_utf8(const char *s, size_t n) {
    size_t i = 0, letters = 0, chars = 0, good = 0;
    while (i < n) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32 || c == 127) return 0;
        if (c < 0x80) {
            chars++;
            if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')) {
                letters++; good++;
            } else if ((c >= '0' && c <= '9') || c == ' ' || c == '_' || c == '.'
                       || c == '/' || c == ':' || c == '-' || c == '|' || c == '$'
                       || c == ',' || c == '?' || c == '=' || c == '&') {
                good++;
            }
            i += 1;
        } else if ((c & 0xE0) == 0xC0) {
            if (i + 1 >= n || c < 0xC2) return 0;
            if (((unsigned char)s[i + 1] & 0xC0) != 0x80) return 0;
            chars++; letters++; good++;
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if (i + 2 >= n) return 0;
            unsigned char c1 = (unsigned char)s[i + 1];
            unsigned char c2 = (unsigned char)s[i + 2];
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return 0;
            if (c == 0xE0 && c1 < 0xA0) return 0;
            chars++; letters++; good++;
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (i + 3 >= n || c > 0xF4) return 0;
            if (((unsigned char)s[i + 1] & 0xC0) != 0x80 ||
                ((unsigned char)s[i + 2] & 0xC0) != 0x80 ||
                ((unsigned char)s[i + 3] & 0xC0) != 0x80) return 0;
            chars++; good++;
            i += 4;
        } else {
            return 0;
        }
    }
    if (chars < 4 || letters < 3) return 0;
    if (good * 100 < chars * 80) return 0;
    return 1;
}

static void record_printable_const(SandboxCtx *ctx, const char *s, size_t n) {
    if (!ctx || ctx->const_count >= MAX_CAPTURED_CONSTS) return;
    if (n < 4 || n > MAX_CONST_LEN) return;
    if (!is_valid_printable_utf8(s, n)) return;

    uint32_t h = fnv1a(s, n);
    uint32_t slot = h & (CONST_HASH_BUCKETS - 1);
    for (int probe = 0; probe < 16; probe++) {
        uint32_t cur = ctx->seen_hashes[(slot + probe) & (CONST_HASH_BUCKETS - 1)];
        if (cur == h) return;
        if (cur == 0) {
            ctx->seen_hashes[(slot + probe) & (CONST_HASH_BUCKETS - 1)] = h;
            break;
        }
    }

    ctx->const_count++;
    sb_append(&ctx->const_buf, "    ");
    sb_append_lua_escaped_utf8(&ctx->const_buf, s, n);
    sb_append(&ctx->const_buf, ",\n");
}

static void sandbox_hook(lua_State *L, lua_Debug *ar) {
    (void)ar;
    lua_pushlightuserdata(L, &SANDBOX_CTX_KEY);
    lua_rawget(L, LUA_REGISTRYINDEX);
    SandboxCtx *ctx = (SandboxCtx *)lua_touserdata(L, -1);
    lua_pop(L, 1);
    if (!ctx) return;

    if (ctx->aborted) {
        luaL_error(L, "SANDBOX_LIMIT_REACHED");
        return;
    }

    ctx->steps += 100000;
    if (ctx->steps >= ctx->max_steps || (now_ms() - ctx->start_ms) >= ctx->max_time_ms) {
        ctx->aborted = 1;
        lua_sethook(L, sandbox_hook, LUA_MASKCOUNT, 500);
        luaL_error(L, "SANDBOX_LIMIT_REACHED");
    }
}

static int fast_string_sub(lua_State *L) {
    SandboxCtx *ctx = (SandboxCtx *)lua_touserdata(L, lua_upvalueindex(1));
    size_t l = 0;
    const char *s = luaL_checklstring(L, 1, &l);
    ptrdiff_t start = luaL_checkinteger(L, 2);
    ptrdiff_t end = luaL_optinteger(L, 3, -1);
    if (start < 0) start = (ptrdiff_t)l + start + 1;
    if (end < 0) end = (ptrdiff_t)l + end + 1;
    if (start < 1) start = 1;
    if (end > (ptrdiff_t)l) end = (ptrdiff_t)l;
    if (start <= end) {
        size_t out_len = (size_t)(end - start + 1);
        const char *ptr = s + (start - 1);
        if (out_len >= 4 && out_len <= MAX_CONST_LEN) {
            record_printable_const(ctx, ptr, out_len);
        }
        lua_pushlstring(L, ptr, out_len);
    } else {
        lua_pushliteral(L, "");
    }
    return 1;
}

static int fast_table_concat(lua_State *L) {
    SandboxCtx *ctx = (SandboxCtx *)lua_touserdata(L, lua_upvalueindex(2));
    int nargs = lua_gettop(L);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, 1);
    if (lua_isstring(L, -1)) {
        size_t out_len = 0;
        const char *res = lua_tolstring(L, -1, &out_len);
        if (res && out_len >= 4 && out_len <= MAX_CONST_LEN) {
            record_printable_const(ctx, res, out_len);
        }
    }
    return 1;
}

static int safe_os_clock(lua_State *L) {
    SandboxCtx *ctx = (SandboxCtx *)lua_touserdata(L, lua_upvalueindex(1));
    double secs = ctx ? (double)(now_ms() - ctx->start_ms) / 1000.0 : 0.0;
    lua_pushnumber(L, secs);
    return 1;
}

static int safe_os_time(lua_State *L) {
    lua_pushnumber(L, (lua_Number)time(NULL));
    return 1;
}

static int safe_os_difftime(lua_State *L) {
    lua_Number t2 = luaL_checknumber(L, 1);
    lua_Number t1 = luaL_optnumber(L, 2, 0);
    lua_pushnumber(L, t2 - t1);
    return 1;
}

static uint32_t to_u32(lua_State *L, int idx) {
    double d = luaL_checknumber(L, idx);
    int64_t v = (int64_t)d;
    return (uint32_t)(v & 0xFFFFFFFFLL);
}

static int b32_band(lua_State *L) {
    uint32_t r = 0xFFFFFFFFu;
    int n = lua_gettop(L);
    for (int i = 1; i <= n; i++) r &= to_u32(L, i);
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_bor(lua_State *L) {
    uint32_t r = 0;
    int n = lua_gettop(L);
    for (int i = 1; i <= n; i++) r |= to_u32(L, i);
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_bxor(lua_State *L) {
    uint32_t r = 0;
    int n = lua_gettop(L);
    for (int i = 1; i <= n; i++) r ^= to_u32(L, i);
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_bnot(lua_State *L) {
    lua_pushnumber(L, (lua_Number)(~to_u32(L, 1)));
    return 1;
}

static int b32_btest(lua_State *L) {
    uint32_t r = 0xFFFFFFFFu;
    int n = lua_gettop(L);
    for (int i = 1; i <= n; i++) r &= to_u32(L, i);
    lua_pushboolean(L, r != 0);
    return 1;
}

static int b32_lshift(lua_State *L) {
    uint32_t x = to_u32(L, 1);
    int disp = (int)luaL_checkinteger(L, 2);
    uint32_t r = (disp >= 0) ? ((disp >= 32) ? 0u : (x << disp)) : ((-disp >= 32) ? 0u : (x >> (-disp)));
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_rshift(lua_State *L) {
    uint32_t x = to_u32(L, 1);
    int disp = (int)luaL_checkinteger(L, 2);
    uint32_t r = (disp >= 0) ? ((disp >= 32) ? 0u : (x >> disp)) : ((-disp >= 32) ? 0u : (x << (-disp)));
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_arshift(lua_State *L) {
    int32_t x = (int32_t)to_u32(L, 1);
    int disp = (int)luaL_checkinteger(L, 2);
    uint32_t r = (disp >= 0) ? ((disp >= 32) ? (uint32_t)(x < 0 ? -1 : 0) : (uint32_t)(x >> disp))
                             : ((-disp >= 32) ? 0u : ((uint32_t)x << (-disp)));
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_lrotate(lua_State *L) {
    uint32_t x = to_u32(L, 1);
    unsigned int disp = (unsigned int)(luaL_checkinteger(L, 2) & 31);
    uint32_t r = (disp == 0) ? x : ((x << disp) | (x >> (32 - disp)));
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_rrotate(lua_State *L) {
    uint32_t x = to_u32(L, 1);
    unsigned int disp = (unsigned int)(luaL_checkinteger(L, 2) & 31);
    uint32_t r = (disp == 0) ? x : ((x >> disp) | (x << (32 - disp)));
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static int b32_extract(lua_State *L) {
    uint32_t x = to_u32(L, 1);
    int f = (int)luaL_checkinteger(L, 2);
    int w = (int)luaL_optinteger(L, 3, 1);
    if (f < 0 || f >= 32 || w <= 0) { lua_pushnumber(L, 0); return 1; }
    uint32_t mask = (w >= 32) ? 0xFFFFFFFFu : ((1u << w) - 1u);
    lua_pushnumber(L, (lua_Number)((x >> f) & mask));
    return 1;
}

static int b32_replace(lua_State *L) {
    uint32_t x = to_u32(L, 1);
    uint32_t v = to_u32(L, 2);
    int f = (int)luaL_checkinteger(L, 3);
    int w = (int)luaL_optinteger(L, 4, 1);
    if (f < 0 || f >= 32 || w <= 0) { lua_pushnumber(L, (lua_Number)x); return 1; }
    uint32_t mask = (w >= 32) ? 0xFFFFFFFFu : ((1u << w) - 1u);
    uint32_t r = (x & ~(mask << f)) | ((v & mask) << f);
    lua_pushnumber(L, (lua_Number)r);
    return 1;
}

static const luaL_Reg BIT32_LIB[] = {
    {"band", b32_band}, {"bor", b32_bor}, {"bxor", b32_bxor}, {"bnot", b32_bnot},
    {"btest", b32_btest}, {"lshift", b32_lshift}, {"rshift", b32_rshift},
    {"arshift", b32_arshift}, {"lrotate", b32_lrotate}, {"rrotate", b32_rrotate},
    {"extract", b32_extract}, {"replace", b32_replace}, {NULL, NULL}
};

/* Phần 1: Bổ sung đầy đủ hàm chuẩn Luau (table.*, string.split, math.*) để tránh lỗi nil */
static const char *HARNESS_PART_1 =
"table.unpack = table.unpack or unpack\n"
"table.pack = table.pack or function(...) return { n = select('#', ...), ... } end\n"
"table.find = table.find or function(t, v, init)\n"
"    if type(t) ~= 'table' then return nil end\n"
"    for i = (init or 1), #t do if t[i] == v then return i end end\n"
"    return nil\n"
"end\n"
"table.create = table.create or function(n, v)\n"
"    local t = {}\n"
"    if v ~= nil then for i = 1, (n or 0) do t[i] = v end end\n"
"    return t\n"
"end\n"
"table.clear = table.clear or function(t)\n"
"    if type(t) == 'table' then for k in pairs(t) do t[k] = nil end end\n"
"end\n"
"table.clone = table.clone or function(t)\n"
"    if type(t) ~= 'table' then return t end\n"
"    local c = {} for k, v in pairs(t) do c[k] = v end return c\n"
"end\n"
"table.freeze = table.freeze or function(t) return t end\n"
"table.isfrozen = table.isfrozen or function() return false end\n"
"table.move = table.move or function(a1, f, e, t, a2)\n"
"    a2 = a2 or a1\n"
"    for i = 0, (e - f) do a2[t + i] = a1[f + i] end\n"
"    return a2\n"
"end\n"
"string.split = string.split or function(s, sep)\n"
"    local res = {}\n"
"    sep = sep or ','\n"
"    if sep == '' then\n"
"        for i = 1, #s do res[i] = s:sub(i, i) end\n"
"        return res\n"
"    end\n"
"    local pos = 1\n"
"    while true do\n"
"        local st, en = string.find(s, sep, pos, true)\n"
"        if not st then table.insert(res, string.sub(s, pos)) break end\n"
"        table.insert(res, string.sub(s, pos, st - 1))\n"
"        pos = en + 1\n"
"    end\n"
"    return res\n"
"end\n"
"math.clamp = math.clamp or function(x, mn, mx) if x < mn then return mn elseif x > mx then return mx else return x end end\n"
"math.round = math.round or function(x) return math.floor(x + 0.5) end\n"
"math.sign = math.sign or function(x) if x > 0 then return 1 elseif x < 0 then return -1 else return 0 end end\n"
"math.noise = math.noise or function() return 0 end\n"
"\n"
"local _orig_loadstring = loadstring\n"
"local _orig_setfenv = setfenv\n"
"local _orig_pcall = pcall\n"
"local _orig_tostring = tostring\n"
"local _orig_type = type\n"
"local _orig_pairs = pairs\n"
"local _orig_ipairs = ipairs\n"
"local _orig_select = select\n"
"local _orig_tinsert = table.insert\n"
"local _orig_tconcat = table.concat\n"
"local _orig_rawget = rawget\n"
"\n"
"local _services, _serviceOrder = {}, {}\n"
"local _trace, _urls, _urlSet = {}, {}, {}\n"
"local _loadstrings, _callbacks = {}, {}\n"
"local _activeTrace = _trace\n"
"local _instCount, _depth = 0, 0\n"
"\n"
"local function addTrace(line)\n"
"    if #_activeTrace < 320 then _orig_tinsert(_activeTrace, line) end\n"
"end\n"
"local function addURL(u)\n"
"    if _orig_type(u) == 'string' and u:match('^https?://') and not _urlSet[u] then\n"
"        _urlSet[u] = true\n"
"        _orig_tinsert(_urls, u)\n"
"    end\n"
"end\n"
"local function escStr(s)\n"
"    s = s:gsub('\\\\', '\\\\\\\\'):gsub('\"', '\\\\\"'):gsub('\\n', '\\\\n'):gsub('\\r', '\\\\r')\n"
"    if #s > 180 then s = s:sub(1, 180) .. '...' end\n"
"    return '\"' .. s .. '\"'\n"
"end\n"
"local function fmtVal(v, d)\n"
"    d = d or 0\n"
"    local tv = _orig_type(v)\n"
"    if tv == 'string' then return escStr(v)\n"
"    elseif tv == 'number' or tv == 'boolean' or tv == 'nil' then return _orig_tostring(v)\n"
"    elseif tv == 'table' then\n"
"        local p = _orig_rawget(v, '__rbx_path')\n"
"        if p then return p end\n"
"        if d >= 1 then return '{...}' end\n"
"        local items, cnt = {}, 0\n"
"        for k, val in _orig_pairs(v) do\n"
"            cnt = cnt + 1\n"
"            if cnt > 6 then _orig_tinsert(items, '...') break end\n"
"            if _orig_type(k) == 'string' and k:match('^[%a_][%w_]*$') then\n"
"                _orig_tinsert(items, k .. ' = ' .. fmtVal(val, d + 1))\n"
"            else\n"
"                _orig_tinsert(items, fmtVal(val, d + 1))\n"
"            end\n"
"        end\n"
"        return '{ ' .. _orig_tconcat(items, ', ') .. ' }'\n"
"    elseif tv == 'function' then return 'function(...) end'\n"
"    else return _orig_tostring(v) end\n"
"end\n"
"local function fmtArgs(...)\n"
"    local n = _orig_select('#', ...)\n"
"    local parts = {}\n"
"    for i = 1, n do parts[i] = fmtVal(_orig_select(i, ...), 0) end\n"
"    return _orig_tconcat(parts, ', ')\n"
"end\n"
"local function registerCallback(label, fn)\n"
"    if _orig_type(fn) == 'function' and #_callbacks < 45 then\n"
"        _orig_tinsert(_callbacks, { label = label, fn = fn })\n"
"    end\n"
"end\n";

/* Phần 2: Giả lập Roblox Object Tree đầy đủ */
static const char *HARNESS_PART_2 =
"local makeNode\n"
"local function makeMethod(parentPath, methodName)\n"
"    return function(self, ...)\n"
"        local a1 = _orig_select(1, ...)\n"
"        local a2 = _orig_select(2, ...)\n"
"        if methodName == 'GetService' or methodName == 'FindService' then\n"
"            if _orig_type(a1) == 'string' and a1 ~= '' then\n"
"                local clean = a1:gsub('[^%w_]', '_')\n"
"                if not _services[clean] then\n"
"                    _services[clean] = 'local ' .. clean .. ' = game:GetService(' .. escStr(a1) .. ')'\n"
"                    _orig_tinsert(_serviceOrder, clean)\n"
"                end\n"
"                return makeNode(clean)\n"
"            end\n"
"        elseif methodName == 'HttpGet' or methodName == 'HttpGetAsync' then\n"
"            addURL(a1)\n"
"            addTrace('local _httpRes = ' .. parentPath .. ':' .. methodName .. '(' .. fmtArgs(...) .. ')')\n"
"            return 'return setmetatable({}, { __index = function() return function() return {} end end })'\n"
"        elseif methodName == 'IsLoaded' then\n"
"            return true\n"
"        elseif methodName == 'JSONDecode' then\n"
"            return {}\n"
"        elseif methodName == 'JSONEncode' then\n"
"            return '{}'\n"
"        elseif methodName == 'Connect' or methodName == 'Once' then\n"
"            registerCallback(parentPath .. ':' .. methodName, a1)\n"
"            addTrace(parentPath .. ':' .. methodName .. '(function(...) end)')\n"
"            return makeNode('Connection')\n"
"        end\n"
"        if _orig_type(a1) == 'table' then\n"
"            local title = a1.Title or a1.Name or a1.Text or methodName\n"
"            if _orig_type(a1.Callback) == 'function' then\n"
"                registerCallback(_orig_tostring(title), a1.Callback)\n"
"            end\n"
"        elseif _orig_type(a2) == 'function' then\n"
"            registerCallback(_orig_tostring(a1 or methodName), a2)\n"
"        end\n"
"        local argsStr = fmtArgs(...)\n"
"        if methodName == 'FireServer' or methodName == 'InvokeServer' or methodName == 'Destroy'\n"
"           or methodName == 'Create' or methodName == 'Play' or methodName == 'Kick'\n"
"           or methodName:match('^Add') or methodName:match('^Create') or methodName:match('^Make') then\n"
"            addTrace(parentPath .. ':' .. methodName .. '(' .. argsStr .. ')')\n"
"        end\n"
"        return makeNode(parentPath .. ':' .. methodName .. '(' .. argsStr .. ')')\n"
"    end\n"
"end\n"
"\n"
"makeNode = function(path)\n"
"    local node = { __rbx_path = path }\n"
"    return setmetatable(node, {\n"
"        __index = function(t, k)\n"
"            if _orig_type(k) ~= 'string' then return makeNode(path .. '[' .. fmtVal(k) .. ']') end\n"
"            if k == 'PlaceId' or k == 'GameId' then return 2753915549 end\n"
"            if k == 'UserId' then return 1000001 end\n"
"            if k == 'Name' then return path:match('[^%.]+$') or 'Object' end\n"
"            if k == 'TouchEnabled' then return true end\n"
"            if k == 'KeyboardEnabled' then return false end\n"
"            if k == 'X' or k == 'Y' or k == 'Z' or k == 'Magnitude' or k == 'Health' or k == 'MaxHealth' or k == 'WalkSpeed' then return 100 end\n"
"            if k == 'GetChildren' or k == 'GetDescendants' or k == 'GetPlayers' then\n"
"                return function() return {} end\n"
"            elseif k == 'IsA' then\n"
"                return function() return true end\n"
"            end\n"
"            if k == 'GetService' or k == 'FindService' or k == 'HttpGet' or k == 'HttpGetAsync'\n"
"               or k == 'IsLoaded' or k == 'JSONDecode' or k == 'JSONEncode'\n"
"               or k == 'WaitForChild' or k == 'FindFirstChild' or k == 'FindFirstChildOfClass'\n"
"               or k == 'Connect' or k == 'Once' or k == 'FireServer' or k == 'InvokeServer'\n"
"               or k == 'Destroy' or k == 'Clone' or k == 'Create' or k == 'Play' or k == 'Wait'\n"
"               or k:match('^Add') or k:match('^Create') or k:match('^Make') or k == 'Notify' then\n"
"                return makeMethod(path, k)\n"
"            end\n"
"            return makeNode(path .. '.' .. k)\n"
"        end,\n"
"        __newindex = function(t, k, v)\n"
"            addTrace(path .. '.' .. _orig_tostring(k) .. ' = ' .. fmtVal(v))\n"
"        end,\n"
"        __call = function(t, ...)\n"
"            addTrace(path .. '(' .. fmtArgs(...) .. ')')\n"
"            return makeNode(path .. '()')\n"
"        end,\n"
"        __tostring = function() return path end,\n"
"        __concat = function(a, b) return _orig_tostring(a) .. _orig_tostring(b) end,\n"
"        __add = function() return 0 end, __sub = function() return 0 end,\n"
"        __mul = function() return 0 end, __div = function() return 1 end,\n"
"        __len = function() return 0 end\n"
"    })\n"
"end\n";

/* Phần 3: Executor ENV đầy đủ + Chạy Target + Xuất Marker cho Swift */
static const char *HARNESS_PART_3 =
"local ENV = {}\n"
"local BASE_KEYS = {}\n"
"ENV._G = ENV; ENV._ENV = ENV; ENV.shared = {}\n"
"ENV.string = string; ENV.table = table; ENV.math = math\n"
"ENV.bit32 = bit32; ENV.bit = bit32; ENV.os = os; ENV.coroutine = coroutine\n"
"ENV.pairs = pairs; ENV.ipairs = ipairs; ENV.next = next\n"
"ENV.pcall = pcall; ENV.xpcall = xpcall; ENV.select = select; ENV.unpack = unpack\n"
"ENV.tonumber = tonumber; ENV.tostring = tostring; ENV.type = type\n"
"ENV.typeof = function(v)\n"
"    if _orig_type(v) == 'table' and _orig_rawget(v, '__rbx_path') then return 'Instance' end\n"
"    return _orig_type(v)\n"
"end\n"
"ENV.rawget = rawget; ENV.rawset = rawset; ENV.rawequal = rawequal\n"
"ENV.setmetatable = setmetatable; ENV.getmetatable = getmetatable\n"
"ENV.assert = assert; ENV.error = error\n"
"ENV.getfenv = function() return ENV end\n"
"ENV.setfenv = function(fn, e) return fn end\n"
"ENV.getgenv = function() return ENV end\n"
"ENV.getrenv = function() return ENV end\n"
"ENV.getrawmetatable = getmetatable\n"
"ENV.setreadonly = function() end\n"
"ENV.make_writeable = function() end\n"
"ENV.newcclosure = function(f) return f end\n"
"ENV.cloneref = function(o) return o end\n"
"ENV.gethui = function() return makeNode('CoreGui') end\n"
"ENV.getnilinstances = function() return {} end\n"
"ENV.getinstances = function() return {} end\n"
"ENV.getconnections = function() return {} end\n"
"ENV.firesignal = function() end\n"
"ENV.fireclickdetector = function() end\n"
"ENV.firetouchinterest = function() end\n"
"ENV.fireproximityprompt = function() end\n"
"ENV.sethiddenproperty = function() end\n"
"ENV.gethiddenproperty = function() return nil end\n"
"ENV.getcallingscript = function() return makeNode('script') end\n"
"ENV.isnetworkowner = function() return true end\n"
"ENV.setfpscap = function() end\n"
"ENV.queue_on_teleport = function() end\n"
"ENV.hookfunction = function(a, b) return a end\n"
"ENV.hookmetamethod = function(a, b, c) return function() end end\n"
"ENV.checkcaller = function() return true end\n"
"ENV.islclosure = function(f) return _orig_type(f) == 'function' end\n"
"ENV.iscclosure = function() return false end\n"
"ENV.identifyexecutor = function() return 'Delta', '2.0' end\n"
"ENV.getexecutorname = function() return 'Delta' end\n"
"ENV.setclipboard = function(s) addTrace('setclipboard(' .. fmtVal(s) .. ')') end\n"
"ENV.isfile = function() return false end\n"
"ENV.isfolder = function() return false end\n"
"ENV.makefolder = function() end\n"
"ENV.writefile = function(n, c) addTrace('writefile(' .. fmtVal(n) .. ', <' .. #_orig_tostring(c) .. ' bytes>)') end\n"
"ENV.readfile = function() return '' end\n"
"ENV.print = function(...) addTrace('print(' .. fmtArgs(...) .. ')') end\n"
"ENV.warn = function(...) addTrace('warn(' .. fmtArgs(...) .. ')') end\n"
"ENV.tick = os.clock; ENV.time = os.clock\n"
"ENV.wait = function() return 0.016 end\n"
"ENV.spawn = function(fn) registerCallback('spawn', fn) end\n"
"ENV.delay = function(_, fn) registerCallback('delay', fn) end\n"
"ENV.task = {\n"
"    wait = function() return 0.016 end,\n"
"    spawn = function(fn) registerCallback('task.spawn', fn) end,\n"
"    defer = function(fn) registerCallback('task.defer', fn) end,\n"
"    delay = function(_, fn) registerCallback('task.delay', fn) end\n"
"}\n"
"local function mockRequest(opts)\n"
"    if _orig_type(opts) == 'table' and opts.Url then\n"
"        addURL(opts.Url)\n"
"        addTrace('local _req = request({ Url = ' .. escStr(opts.Url) .. ', Method = ' .. escStr(opts.Method or 'GET') .. ' })')\n"
"    end\n"
"    return { StatusCode = 200, Success = true, Body = '' }\n"
"end\n"
"ENV.request = mockRequest; ENV.http_request = mockRequest\n"
"ENV.syn = { request = mockRequest, protect_gui = function() end }\n"
"ENV.http = { request = mockRequest }\n"
"ENV.game = makeNode('game'); ENV.Game = ENV.game\n"
"ENV.workspace = makeNode('workspace'); ENV.Workspace = ENV.workspace\n"
"ENV.script = makeNode('script'); ENV.Enum = makeNode('Enum')\n"
"ENV.Vector3 = makeNode('Vector3'); ENV.Vector2 = makeNode('Vector2')\n"
"ENV.CFrame = makeNode('CFrame'); ENV.Color3 = makeNode('Color3')\n"
"ENV.UDim = makeNode('UDim'); ENV.UDim2 = makeNode('UDim2')\n"
"ENV.TweenInfo = makeNode('TweenInfo'); ENV.Drawing = makeNode('Drawing')\n"
"ENV.BrickColor = makeNode('BrickColor'); ENV.RaycastParams = makeNode('RaycastParams')\n"
"ENV.Instance = {\n"
"    new = function(cls, parent)\n"
"        _instCount = _instCount + 1\n"
"        local varName = (_orig_type(cls) == 'string' and cls:gsub('[^%w_]', '_') or 'Obj') .. '_' .. _instCount\n"
"        addTrace('local ' .. varName .. ' = Instance.new(' .. fmtVal(cls) .. ')')\n"
"        if parent then addTrace(varName .. '.Parent = ' .. fmtVal(parent)) end\n"
"        return makeNode(varName)\n"
"    end\n"
"}\n"
"ENV.loadstring = function(src, chunkName)\n"
"    if _orig_type(src) == 'string' and #src > 0 then\n"
"        if #_loadstrings < 8 then _orig_tinsert(_loadstrings, src) end\n"
"        if _depth < 4 then\n"
"            _depth = _depth + 1\n"
"            local fn = _orig_loadstring(src, chunkName or '@unpacked')\n"
"            if fn then\n"
"                _orig_setfenv(fn, ENV)\n"
"                return function(...)\n"
"                    local ok, r1, r2 = _orig_pcall(fn, ...)\n"
"                    _depth = _depth - 1\n"
"                    if ok then return r1, r2 end\n"
"                    return nil\n"
"                end\n"
"            end\n"
"            _depth = _depth - 1\n"
"        end\n"
"    end\n"
"    return function() end\n"
"end\n"
"ENV.load = ENV.loadstring\n"
"for k in _orig_pairs(ENV) do BASE_KEYS[k] = true end\n"
"\n"
"function __RUN_TARGET(codeStr)\n"
"    local fn, compileErr = _orig_loadstring(codeStr, '@target')\n"
"    if not fn then\n"
"        return '-- [SANDBOX_SYNTAX_FALLBACK] ' .. _orig_tostring(compileErr)\n"
"    end\n"
"    _orig_setfenv(fn, ENV)\n"
"    local ok, runErr = _orig_pcall(fn)\n"
"    local featureBlocks = {}\n"
"    for idx, cb in _orig_ipairs(_callbacks) do\n"
"        local subTrace = {}\n"
"        _activeTrace = subTrace\n"
"        _orig_pcall(cb.fn, true)\n"
"        if #subTrace > 0 then\n"
"            _orig_tinsert(featureBlocks, { idx = idx, label = cb.label, lines = subTrace })\n"
"        end\n"
"    end\n"
"    _activeTrace = _trace\n"
"    local envVars = {}\n"
"    for k, v in _orig_pairs(ENV) do\n"
"        if not BASE_KEYS[k] and _orig_type(k) == 'string' and #envVars < 60 then\n"
"            local clean = k:gsub('[^%w_]', '_')\n"
"            if clean:match('^%d') then clean = '_' .. clean end\n"
"            _orig_tinsert(envVars, 'local ' .. clean .. ' = ' .. fmtVal(v, 0))\n"
"        end\n"
"    end\n"
"    local out = {}\n"
"    _orig_tinsert(out, '-- [SANDBOX_OK] Status: ' .. (ok and 'Hoàn tất an toàn' or ('Dừng an toàn: ' .. _orig_tostring(runErr))))\n"
"    for _, u in _orig_ipairs(_urls) do\n"
"        _orig_tinsert(out, '-- <<<RBX_URL>>>' .. u)\n"
"    end\n"
"    if #_loadstrings > 0 then\n"
"        local deepest = _loadstrings[#_loadstrings]\n"
"        _orig_tinsert(out, '-- <<<RBX_UNPACKED_START>>>')\n"
"        _orig_tinsert(out, deepest)\n"
"        _orig_tinsert(out, '-- <<<RBX_UNPACKED_END>>>')\n"
"    end\n"
"    if #_urls > 0 then\n"
"        _orig_tinsert(out, '')\n"
"        _orig_tinsert(out, '-- ==========================================================')\n"
"        _orig_tinsert(out, '-- [1] URL / API ẨN BẮT ĐƯỢC KHI CHẠY (' .. #_urls .. ')')\n"
"        _orig_tinsert(out, '-- ==========================================================')\n"
"        _orig_tinsert(out, 'local RUNTIME_URLS = {')\n"
"        for _, u in _orig_ipairs(_urls) do _orig_tinsert(out, '    ' .. escStr(u) .. ',') end\n"
"        _orig_tinsert(out, '}')\n"
"    end\n"
"    if #_serviceOrder > 0 or #envVars > 0 or #_trace > 0 then\n"
"        _orig_tinsert(out, '')\n"
"        _orig_tinsert(out, '-- ==========================================================')\n"
"        _orig_tinsert(out, '-- [2] KHAI BÁO LOCAL & LUỒNG LỆNH ROBLOX ĐÃ TÁI TẠO')\n"
"        _orig_tinsert(out, '-- ==========================================================')\n"
"        for _, key in _orig_ipairs(_serviceOrder) do _orig_tinsert(out, _services[key]) end\n"
"        for _, line in _orig_ipairs(envVars) do _orig_tinsert(out, line) end\n"
"        if (#_serviceOrder > 0 or #envVars > 0) and #_trace > 0 then _orig_tinsert(out, '') end\n"
"        for _, line in _orig_ipairs(_trace) do _orig_tinsert(out, line) end\n"
"    end\n"
"    if #featureBlocks > 0 then\n"
"        _orig_tinsert(out, '')\n"
"        _orig_tinsert(out, '-- ==========================================================')\n"
"        _orig_tinsert(out, '-- [3] HÀM TÍNH NĂNG LOCAL TÁI TẠO TỪ CALLBACK (' .. #featureBlocks .. ')')\n"
"        _orig_tinsert(out, '-- ==========================================================')\n"
"        for _, blk in _orig_ipairs(featureBlocks) do\n"
"            _orig_tinsert(out, '-- Callback: ' .. blk.label)\n"
"            _orig_tinsert(out, 'local function feature_' .. blk.idx .. '()')\n"
"            for _, l in _orig_ipairs(blk.lines) do _orig_tinsert(out, '    ' .. l) end\n"
"            _orig_tinsert(out, 'end')\n"
"        end\n"
"    end\n"
"    return _orig_tconcat(out, '\\n')\n"
"end\n";

static void open_safe_lib(lua_State *L, lua_CFunction fn, const char *name) {
    lua_pushcfunction(L, fn);
    lua_pushstring(L, name);
    lua_call(L, 1, 0);
}

const char *run_lua_sandbox_deobfuscator(const char *script_utf8, int32_t max_instructions, int32_t max_time_ms) {
    if (!script_utf8) return NULL;

    SandboxCtx *ctx = (SandboxCtx *)calloc(1, sizeof(SandboxCtx));
    if (!ctx) return NULL;
    ctx->start_ms = now_ms();
    ctx->max_time_ms = max_time_ms > 0 ? max_time_ms : 10000;
    ctx->max_steps = max_instructions > 0 ? (int64_t)max_instructions : 150000000LL;
    sb_init(&ctx->const_buf);

    lua_State *L = luaL_newstate();
    if (!L) {
        free(ctx->const_buf.data);
        free(ctx);
        return NULL;
    }

    lua_pushlightuserdata(L, &SANDBOX_CTX_KEY);
    lua_pushlightuserdata(L, ctx);
    lua_rawset(L, LUA_REGISTRYINDEX);

    open_safe_lib(L, luaopen_base, "");
    open_safe_lib(L, luaopen_table, LUA_TABLIBNAME);
    open_safe_lib(L, luaopen_string, LUA_STRLIBNAME);
    open_safe_lib(L, luaopen_math, LUA_MATHLIBNAME);

    lua_pushnil(L); lua_setglobal(L, "dofile");
    lua_pushnil(L); lua_setglobal(L, "loadfile");

    luaL_register(L, "bit32", BIT32_LIB);
    lua_pop(L, 1);

    lua_newtable(L);
    lua_pushlightuserdata(L, ctx);
    lua_pushcclosure(L, safe_os_clock, 1);
    lua_setfield(L, -2, "clock");
    lua_pushcfunction(L, safe_os_time);
    lua_setfield(L, -2, "time");
    lua_pushcfunction(L, safe_os_difftime);
    lua_setfield(L, -2, "difftime");
    lua_setglobal(L, "os");

    StrBuf harness;
    sb_init(&harness);
    sb_append(&harness, HARNESS_PART_1);
    sb_append(&harness, HARNESS_PART_2);
    sb_append(&harness, HARNESS_PART_3);

    if (luaL_loadbuffer(L, harness.data, harness.len, "@harness") != 0 ||
        lua_pcall(L, 0, 0, 0) != 0) {
        const char *err = lua_tostring(L, -1);
        StrBuf fail;
        sb_init(&fail);
        sb_append(&fail, "-- [SANDBOX_ERROR] ");
        sb_append(&fail, err ? err : "Failed to init harness");
        free(harness.data);
        lua_close(L);
        free(ctx->const_buf.data);
        free(ctx);
        return fail.data;
    }
    free(harness.data);

    lua_getglobal(L, "string");
    if (lua_istable(L, -1)) {
        lua_pushlightuserdata(L, ctx);
        lua_pushcclosure(L, fast_string_sub, 1);
        lua_setfield(L, -2, "sub");
    }
    lua_pop(L, 1);

    lua_getglobal(L, "table");
    if (lua_istable(L, -1)) {
        lua_getfield(L, -1, "concat");
        if (lua_isfunction(L, -1)) {
            lua_pushlightuserdata(L, ctx);
            lua_pushcclosure(L, fast_table_concat, 2);
            lua_setfield(L, -2, "concat");
        } else {
            lua_pop(L, 1);
        }
    }
    lua_pop(L, 1);

    lua_sethook(L, sandbox_hook, LUA_MASKCOUNT, 100000);

    StrBuf final_out;
    sb_init(&final_out);

    lua_getglobal(L, "__RUN_TARGET");
    lua_pushlstring(L, script_utf8, strlen(script_utf8));
    if (lua_pcall(L, 1, 1, 0) == 0 && lua_isstring(L, -1)) {
        size_t res_len = 0;
        const char *res_str = lua_tolstring(L, -1, &res_len);
        sb_append_n(&final_out, res_str, res_len);
    } else {
        const char *err = lua_tostring(L, -1);
        sb_append(&final_out, "-- [SANDBOX_ABORT] ");
        sb_append(&final_out, err ? err : "Stopped");
    }

    if (ctx->const_count > 0 && ctx->const_buf.data && ctx->const_buf.len > 0) {
        char meta[180];
        snprintf(
            meta,
            sizeof(meta),
            "\n\n-- ==========================================================\n"
            "-- [4] CHUỖI & HẰNG SỐ UTF-8 BẮT TRỰC TIẾP TỪ VM (%d chuỗi)\n"
            "-- ==========================================================\n"
            "local VM_DECRYPTED_STRINGS = {\n",
            ctx->const_count
        );
        sb_append(&final_out, meta);
        sb_append_n(&final_out, ctx->const_buf.data, ctx->const_buf.len);
        sb_append(&final_out, "}\n");
    }

    lua_close(L);
    free(ctx->const_buf.data);
    free(ctx);
    return final_out.data;
}

void free_lua_sandbox_result(const char *ptr) {
    if (ptr) free((void *)ptr);
}
