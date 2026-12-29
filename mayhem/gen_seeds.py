#!/usr/bin/env python3
"""Adds directory entries, a chunked file, xattrs and a nested catalog to the empty catalog made by gen_seeds.cc."""
import hashlib, sqlite3, struct, sys

def md5(path):
    d = hashlib.md5(path.encode()).digest()
    return struct.unpack('<qq', d)

db = sqlite3.connect(sys.argv[1])
def put(path, parent, flags, size=0, mode=0o100644, hash=None, symlink='', xattr=None):
    name = path.rsplit('/', 1)[-1]
    p1, p2 = md5(path); q1, q2 = md5(parent) if path else (0, 0)
    db.execute("INSERT INTO catalog (md5path_1,md5path_2,parent_1,parent_2,hardlinks,hash,size,mode,mtime,mtimens,flags,name,symlink,uid,gid,xattr)"
               " VALUES (?,?,?,?,1,?,?,?,1700000000,0,?,?,?,0,0,?)",
               (p1, p2, q1, q2, hash, size, mode, flags, name, symlink, xattr))
xv1 = bytes([1, 1, 6, 3]) + b'user.a' + b'xyz'
if db.execute("select count(*) from catalog where name=''").fetchone()[0] == 0:
    put('', '', 1, 4096, 0o40755)
put('/dir', '', 1, 4096, 0o40755)
put('/dir/sub', '/dir', 1 | 2, 4096, 0o40755)
put('/dir/file', '/dir', 4, 5, 0o100644, hashlib.sha1(b'a').digest(), xattr=xv1)
put('/file', '', 4 | 64, 10, 0o100644, hashlib.sha1(b'b').digest())
put('/link', '', 8, 4, 0o120777, symlink='dir')
p1, p2 = md5('/file')
db.execute("INSERT INTO chunks VALUES (?,?,0,5,?)", (p1, p2, hashlib.sha1(b'c1').digest()))
db.execute("INSERT INTO chunks VALUES (?,?,5,5,?)", (p1, p2, hashlib.sha1(b'c2').digest()))
db.execute("INSERT INTO nested_catalogs VALUES ('/dir/sub', ?, 1234)", (hashlib.sha1(b'n').hexdigest(),))
db.commit()
db.execute("VACUUM")
