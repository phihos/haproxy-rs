"""hooked.py SCRIPT: run a script in the reference's liblua with a count hook set, as haproxy runs one.
For measuring: under callgrind (python3 -I, in this process; liblua.py runs its script in a child) or for CPU
time beside `lua-run`. Subtract the figure of an empty script."""
import ctypes, sys
L = ctypes.CDLL("liblua5.4.so.0")
for n,r,a in [("luaL_newstate",ctypes.c_void_p,[]),("luaL_openlibs",None,[ctypes.c_void_p]),
    ("luaL_loadfilex",ctypes.c_int,[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_char_p]),
    ("lua_pcallk",ctypes.c_int,[ctypes.c_void_p,ctypes.c_int,ctypes.c_int,ctypes.c_int,ctypes.c_void_p,ctypes.c_void_p]),
    ("lua_sethook",None,[ctypes.c_void_p,ctypes.c_void_p,ctypes.c_int,ctypes.c_int])]:
    f=getattr(L,n); f.restype=r; f.argtypes=a
s=L.luaL_newstate(); L.luaL_openlibs(s)
H=ctypes.CFUNCTYPE(None,ctypes.c_void_p,ctypes.c_void_p)(lambda a,b:None)
L.luaL_loadfilex(s,sys.argv[1].encode(),None)
L.lua_sethook(s,ctypes.cast(H,ctypes.c_void_p),8,10000)
assert L.lua_pcallk(s,0,0,0,None,None)==0
