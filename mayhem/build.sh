#!/usr/bin/env bash
#
# mayhem/build.sh — build cvmfs's parser libraries and the fuzz harnesses.
#
# cvmfs's own CMake build fetches its externals (LibreSSL, curl, protobuf, ...) at configure time,
# which cannot work air-gapped. The parsers we fuzz only need the system -dev packages (installed in
# mayhem/Dockerfile), so this compiles the relevant cvmfs sources straight from the checkout, once
# sanitized for the harnesses and once with normal flags for the functional self-test.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
# SanCov on the project objects too, so the fuzzer sees coverage inside cvmfs (not just the harness).
FUZZ_COV="-fsanitize=fuzzer-no-link"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
B="$SRC/build-fuzz"        # gitignored by upstream's /build*/ rule
T="$SRC/build-test"
mkdir -p "$B/obj" "$B/bin" "$T/obj"

# Generated protobuf sources + version macros (normally produced by CMake).
protoc --cpp_out="$B" -I"$SRC/cvmfs" "$SRC/cvmfs/cache.proto"
cp "$B/cache.pb.h" "$B/cache.pb.cc" "$T/"
VER=$(tr -d '[:space:]' < "$SRC/VERSION")
IFS=. read -r VMAJ VMIN VPAT <<< "$VER"
cat > "$B/ver.h" <<VEOF
#define CVMFS_VERSION "$VER"
#define CVMFS_VERSION_MAJOR $VMAJ
#define CVMFS_VERSION_MINOR $VMIN
#define CVMFS_VERSION_PATCH $VPAT
#define CVMFS_PATCH_LEVEL "0"
VEOF
cp "$B/ver.h" "$T/ver.h"

SRCS="util/algorithm util/capabilities util/concurrency util/exception util/file_backed_buffer util/logging
util/mmap_file util/namespace util/posix util/raii_temp_dir util/string util/uuid
crypto/crypto_util crypto/hash crypto/encrypt crypto/signature
backoff catalog catalog_counters catalog_sql compression/compression directory_entry globals history_sql
history_sqlite json_document manifest malloc_arena network/dns network/download network/jobinfo
network/sink_file network/sink_mem network/sink_path options pack reflog reflog_sql sanitizer shortstring
sql sqlitemem ssl statistics url whitelist xattr cache_transport
path_filters/dirtab path_filters/inclusion_spec path_filters/relaxed_path_filter
pathspec/pathspec pathspec/pathspec_pattern"
COMMON="-D_FILE_OFFSET_BITS=64 -DCVMFS_RAISE_EXCEPTIONS -fexceptions -std=c++17 -w -I$SRC/cvmfs -I$SRC"

# 1) sanitized project objects (fuzz) + 2) normal-flag objects (functional self-test)
build_lib() {  # <outdir> <flags...>
  local out="$1"; shift
  export OBJ_OUT="$out" OBJ_FLAGS="$*"
  for s in $SRCS; do echo "$s"; done | xargs -P "$MAYHEM_JOBS" -I{} bash -c \
    's="{}"; $CXX $OBJ_FLAGS -c "$SRC/cvmfs/$s.cc" -o "$OBJ_OUT/obj/${s//\//_}.o"'
  $CXX "$@" -c "$out/cache.pb.cc" -o "$out/obj/cache_pb.o"
}
build_lib "$B" $COMMON -I"$B" -include "$B/ver.h" $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_COV -O1
build_lib "$T" $COMMON -I"$T" -include "$T/ver.h" -O1 $COVERAGE_FLAGS

LIBS="-lssl -lcrypto -lnettle -lcurl -lcares -lsqlite3 -lz -lprotobuf-lite -lprotobuf -luuid -lcap -lpacparser -lpthread -ldl -lrt"
# nlohmann json is header-only; cvmfs needs these system libs at link time.

# lsan_off: ASan stays on, leak detection off (docs/rules/c.md)
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"

TARGETS="fuzz_url fuzz_manifest fuzz_json fuzz_xattr fuzz_decompress fuzz_pack fuzz_hash fuzz_sanitizer fuzz_pathspec fuzz_options fuzz_signature fuzz_whitelist"
# File-input targets (plain main(), Mayhem cmd `... @@`): inputs that abort on the very first empty input in libFuzzer.
FILE_TARGETS="fuzz_cache_transport fuzz_catalog fuzz_history"
for t in $TARGETS; do
  $CXX $COMMON -I"$B" -include "$B/ver.h" $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_COV -O1 -c "$SRC/mayhem/harnesses/$t.cc" -o "$B/$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$B/$t.o" "$B"/obj/*.o "$B/lsan_off.o" $LIBS -o "$B/bin/$t"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/$t.o" "$B/standalone_main.o" "$B"/obj/*.o "$B/lsan_off.o" $LIBS -o "$B/bin/$t-standalone"
done

for t in $FILE_TARGETS; do
  $CXX $COMMON -I"$B" -include "$B/ver.h" $SANITIZER_FLAGS $DEBUG_FLAGS $FUZZ_COV -O1 -c "$SRC/mayhem/harnesses/$t.cc" -o "$B/$t.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/$t.o" "$B"/obj/*.o "$B/lsan_off.o" $LIBS -o "$B/bin/$t"
done

# 3) functional self-test, normal flags, no sanitizers
$CXX $COMMON -I"$T" -include "$T/ver.h" -O1 $COVERAGE_FLAGS "$SRC/mayhem/selftest.cc" "$T"/obj/*.o $LIBS -o "$T/cvmfs_selftest"

# 4) upstream's own gtest suite, normal flags: every test/unittests/t_*.cc that builds and runs offline,
#    linked with the rest of the sources upstream's CMake gives cvmfs_unittests (EXTRA_SRCS, test-only) and
#    upstream's own main.cc. Left out, each for an actual failure seen in this image:
#    t_bundle_mgr t_catalog_mgr_client t_cvmfs t_fuse_evict t_magic_xattr t_mountpoint t_telemetry_aggregator
#    t_voms (authz/voms_authz.cc is absent), t_libcvmfs: their sources (mountpoint, fuse_evict, libcvmfs*, ...) don't compile without FUSE/libcvmfs
#    headers/defines in this image (t_cvmfs also needs a FUSE mock); a few t_dns and t_util tests: see test.sh's filter.
EXTRA_SRCS="acl authz/authz authz/authz_curl authz/authz_fetch authz/authz_session cache cache_extern
cache_posix cache_plugin/channel cache_ram cache_stream cache_tiered catalog_downloader
catalog_mgr_ro catalog_mgr_rw catalog_rw catalog_virtual clientctx cvmfs_suid_util
fd_refcount_mgr fetch file_chunk file_watcher gateway_util glue_buffer ingestion/chunk_detector
ingestion/item ingestion/item_mem ingestion/pipeline ingestion/task_chunk
ingestion/task_compress ingestion/task_hash ingestion/task_read ingestion/task_register
ingestion/task_write kvstore libcvmfs_options malloc_heap manifest_fetch monitor nfs4/callback
nfs4/filehandle nfs4/logging nfs4/nfs4_server nfs4/rpc nfs4/xdr network/s3fanout
notify/messages quota quota_posix receiver/commit_processor receiver/params
receiver/payload_processor receiver/reactor receiver/session_token repository_tag
resolv_conf_event_handler ring_buffer server_tool session_context signing_tool sqlitevfs
statistics_database supervisor swissknife swissknife_assistant swissknife_history
swissknife_lease_json swissknife_lease_curl sync_item sync_item_dummy sync_item_tar
sync_mediator sync_union sync_union_tarball tracer upload upload_facility upload_local
upload_gateway upload_s3 upload_spooler_definition wpad file_watcher_inotify"
GT_SKIP=" t_bundle_mgr t_catalog_mgr_client t_cvmfs t_fuse_evict t_magic_xattr t_mountpoint t_telemetry_aggregator t_libcvmfs t_voms "
mkdir -p "$T/gt" "$T/obj_extra"
export T SRC
export GT_FLAGS="$COMMON -DCVMFS_ENABLE_INOTIFY -D_CVMFS_UNITTESTS_ENABLED -I$T -include $T/ver.h -I$SRC/test/common -I$SRC/test/unittests -O1 $COVERAGE_FLAGS"
{
  for s in $EXTRA_SRCS; do echo "cvmfs/$s.cc obj_extra/${s//\//_}.o"; done
  for f in env testutil catalog_test_tools; do echo "test/common/$f.cc obj_extra/tc_$f.o"; done
  echo "test/unittests/c_http_server.cc obj_extra/c_http_server.o"
  echo "test/unittests/main.cc gt/main.o"
  for f in "$SRC"/test/unittests/t_*.cc; do
    n=$(basename "$f" .cc)
    case "$GT_SKIP" in *" $n "*) continue ;; esac
    echo "test/unittests/$n.cc gt/$n.o"
  done
} | xargs -P "$MAYHEM_JOBS" -L1 bash -c '$CXX $GT_FLAGS -c "$SRC/$0" -o "$T/$1"'
$CXX "$T"/gt/*.o "$T"/obj_extra/*.o "$T"/obj/*.o -lgmock -lgtest $LIBS -larchive -o "$T/cvmfs_unittests"
