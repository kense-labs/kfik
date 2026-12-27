#include "kgw_native.h"
#include "kgw_compat.h"

#include <sqlite3.h>
#include <stdlib.h>
#include <string.h>

static uint8_t kgw_copy_cstr(kgw_slice s, char *buf, size_t cap) {
    if (s.len < 0 || (size_t)s.len >= cap) {
        kgw_set_error("SQLite string argument too long");
        return 0;
    }
    for (int64_t i = 0; i < s.len; i++) {
        if (s.data[i] == '\0') {
            kgw_set_error("NUL byte in path or SQL");
            return 0;
        }
    }
    if (s.len > 0) memcpy(buf, s.data, (size_t)s.len);
    buf[s.len] = '\0';
    return 1;
}

static pthread_mutex_t kgw_db_create_mutex = PTHREAD_MUTEX_INITIALIZER;

static uint8_t kgw_prepare_db_file(const char *path) {
#ifdef _WIN32
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            CloseHandle(h);
        } else if (GetLastError() != ERROR_FILE_EXISTS) {
            kgw_set_error("failed to create database file");
            return 0;
        }
        attrs = GetFileAttributesA(path);
    }
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        kgw_set_error("database path is not a regular file");
        return 0;
    }
    return 1;
#else
    struct stat st;
    int status = lstat(path, &st);
    if (status != 0 && errno == ENOENT) {
        int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd >= 0) {
            close(fd);
        } else if (errno != EEXIST) {
            kgw_set_error(strerror(errno));
            return 0;
        }
        status = lstat(path, &st);
    }
    if (status != 0) {
        kgw_set_error(strerror(errno));
        return 0;
    }
    if (!S_ISREG(st.st_mode) || (st.st_mode & 077) != 0) {
        kgw_set_error("database file must be restricted to its owner");
        return 0;
    }
    return 1;
#endif
}

uint64_t kgw_db_open(kgw_slice path) {
    char cpath[4096];
    if (!kgw_copy_cstr(path, cpath, sizeof(cpath))) return 0;

    /* Closing a separate descriptor on an existing database drops this
       process's SQLite file locks. Only open a descriptor for a new file. */
    pthread_mutex_lock(&kgw_db_create_mutex);
    uint8_t ready = kgw_prepare_db_file(cpath);
    pthread_mutex_unlock(&kgw_db_create_mutex);
    if (!ready) return 0;

    sqlite3 *db = NULL;
    if (sqlite3_open_v2(cpath, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        kgw_set_error(db ? sqlite3_errmsg(db) : "sqlite3_open_v2 failed");
        if (db) sqlite3_close(db);
        return 0;
    }
    if (sqlite3_db_readonly(db, "main") != 0) {
        kgw_set_error("database file is not writable");
        sqlite3_close(db);
        return 0;
    }
    sqlite3_busy_timeout(db, 5000);
    const char *journal = sqlite3_libversion_number() >= 3051003
                              ? "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;"
                              : "PRAGMA foreign_keys = ON; PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;";
    char *errmsg = NULL;
    if (sqlite3_exec(db, journal, NULL, NULL, &errmsg) != SQLITE_OK) {
        kgw_set_error(errmsg ? errmsg : sqlite3_errmsg(db));
        if (errmsg) sqlite3_free(errmsg);
        sqlite3_close(db);
        return 0;
    }
    return (uint64_t)(uintptr_t)db;
}

uint64_t kgw_db_open_memory(void) {
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(":memory:", &db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX, NULL) != SQLITE_OK ||
        !sqlite3_db_mutex(db)) {
        if (db) sqlite3_close(db);
        return 0;
    }
    return (uint64_t)(uintptr_t)db;
}

void kgw_db_lock(uint64_t handle) {
    sqlite3_mutex_enter(sqlite3_db_mutex((sqlite3 *)(uintptr_t)handle));
}

void kgw_db_unlock(uint64_t handle) {
    sqlite3_mutex_leave(sqlite3_db_mutex((sqlite3 *)(uintptr_t)handle));
}

uint64_t kgw_db_open_readonly(kgw_slice path) {
    char cpath[4096];
    if (!kgw_copy_cstr(path, cpath, sizeof(cpath))) return 0;
    sqlite3 *db = NULL;
    pthread_mutex_lock(&kgw_db_create_mutex);
    int status = sqlite3_open_v2(cpath, &db, SQLITE_OPEN_READONLY, NULL);
    pthread_mutex_unlock(&kgw_db_create_mutex);
    if (status != SQLITE_OK) {
        kgw_set_error(db ? sqlite3_errmsg(db) : "sqlite3_open_v2 readonly failed");
        if (db) sqlite3_close(db);
        return 0;
    }
    return (uint64_t)(uintptr_t)db;
}

void kgw_db_close(uint64_t db_h) {
    if (db_h) {
        sqlite3_close((sqlite3 *)(uintptr_t)db_h);
    }
}

uint8_t kgw_db_exec(uint64_t db_h, kgw_slice sql) {
    if (!db_h) {
        kgw_set_error("null db handle");
        return 0;
    }
    sqlite3 *db = (sqlite3 *)(uintptr_t)db_h;
    char stack_sql[8192];
    char *buf = stack_sql;
    if (sql.len < 0) {
        kgw_set_error("invalid sql length");
        return 0;
    }
    for (int64_t i = 0; i < sql.len; i++) {
        if (sql.data[i] == '\0') {
            kgw_set_error("NUL byte in SQL");
            return 0;
        }
    }
    if ((size_t)sql.len >= sizeof(stack_sql)) {
        buf = (char *)malloc((size_t)sql.len + 1);
        if (!buf) {
            kgw_set_error("out of memory");
            return 0;
        }
    }
    if (sql.len > 0) memcpy(buf, sql.data, (size_t)sql.len);
    buf[sql.len] = '\0';
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, buf, NULL, NULL, &errmsg);
    if (buf != stack_sql) free(buf);
    if (rc != SQLITE_OK) {
        kgw_set_error(errmsg ? errmsg : sqlite3_errmsg(db));
        if (errmsg) sqlite3_free(errmsg);
        return 0;
    }
    return 1;
}

int64_t kgw_db_changes(uint64_t db_h) {
    if (!db_h) return 0;
    return (int64_t)sqlite3_changes((sqlite3 *)(uintptr_t)db_h);
}

uint64_t kgw_stmt_prepare(uint64_t db_h, kgw_slice sql) {
    if (!db_h) {
        kgw_set_error("null db handle");
        return 0;
    }
    if (sql.len < 0) {
        kgw_set_error("invalid sql length");
        return 0;
    }
    sqlite3 *db = (sqlite3 *)(uintptr_t)db_h;
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, (const char *)(sql.data ? sql.data : (const uint8_t *)""), (int)sql.len, &stmt, NULL);
    if (rc != SQLITE_OK) {
        kgw_set_error(sqlite3_errmsg(db));
        return 0;
    }
    return (uint64_t)(uintptr_t)stmt;
}

uint8_t kgw_stmt_bind_text(uint64_t stmt_h, int32_t idx, kgw_slice val) {
    if (!stmt_h) return 0;
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    const char *ptr = val.data ? (const char *)val.data : "";
    int rc = sqlite3_bind_text(stmt, idx, ptr, (int)val.len, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        kgw_set_error(sqlite3_errmsg(sqlite3_db_handle(stmt)));
        return 0;
    }
    return 1;
}

uint8_t kgw_stmt_bind_i64(uint64_t stmt_h, int32_t idx, int64_t val) {
    if (!stmt_h) return 0;
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    int rc = sqlite3_bind_int64(stmt, idx, (sqlite3_int64)val);
    if (rc != SQLITE_OK) {
        kgw_set_error(sqlite3_errmsg(sqlite3_db_handle(stmt)));
        return 0;
    }
    return 1;
}

uint8_t kgw_stmt_bind_blob(uint64_t stmt_h, int32_t idx, kgw_slice val) {
    if (!stmt_h) return 0;
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    const void *ptr = val.data ? (const void *)val.data : "";
    int rc = sqlite3_bind_blob(stmt, idx, ptr, (int)val.len, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) {
        kgw_set_error(sqlite3_errmsg(sqlite3_db_handle(stmt)));
        return 0;
    }
    return 1;
}

uint8_t kgw_stmt_bind_null(uint64_t stmt_h, int32_t idx) {
    if (!stmt_h) return 0;
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    int rc = sqlite3_bind_null(stmt, idx);
    if (rc != SQLITE_OK) {
        kgw_set_error(sqlite3_errmsg(sqlite3_db_handle(stmt)));
        return 0;
    }
    return 1;
}

int32_t kgw_stmt_step(uint64_t stmt_h) {
    if (!stmt_h) {
        kgw_set_error("null stmt handle");
        return -1;
    }
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    int rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW) return 1;
    if (rc == SQLITE_DONE) return 0;
    kgw_set_error(sqlite3_errmsg(sqlite3_db_handle(stmt)));
    return -1;
}

uint8_t kgw_stmt_col_text(uint64_t stmt_h, int32_t col, k_rref out) {
    if (!stmt_h) return 0;
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) return 0;
    const unsigned char *txt = sqlite3_column_text(stmt, col);
    int len = sqlite3_column_bytes(stmt, col);
    if (txt && len > 0) {
        k_bld_append(out, txt, (int64_t)len);
    }
    return 1;
}

uint8_t kgw_stmt_col_blob(uint64_t stmt_h, int32_t col, k_rref out) {
    if (!stmt_h) return 0;
    sqlite3_stmt *stmt = (sqlite3_stmt *)(uintptr_t)stmt_h;
    if (sqlite3_column_type(stmt, col) == SQLITE_NULL) return 0;
    const void *blob = sqlite3_column_blob(stmt, col);
    int len = sqlite3_column_bytes(stmt, col);
    if (blob && len > 0) {
        k_bld_append(out, blob, (int64_t)len);
    }
    return 1;
}

int64_t kgw_stmt_col_i64(uint64_t stmt_h, int32_t col) {
    if (!stmt_h) return 0;
    return (int64_t)sqlite3_column_int64((sqlite3_stmt *)(uintptr_t)stmt_h, col);
}

uint8_t kgw_stmt_col_is_null(uint64_t stmt_h, int32_t col) {
    if (!stmt_h) return 1;
    return sqlite3_column_type((sqlite3_stmt *)(uintptr_t)stmt_h, col) == SQLITE_NULL ? 1 : 0;
}

void kgw_stmt_finalize(uint64_t stmt_h) {
    if (stmt_h) {
        sqlite3_finalize((sqlite3_stmt *)(uintptr_t)stmt_h);
    }
}

uint8_t kgw_db_backup(kgw_slice src_path, kgw_slice dst_path) {
    char csrc[4096], cdst[4096];
    if (!kgw_copy_cstr(src_path, csrc, sizeof(csrc))) return 0;
    if (!kgw_copy_cstr(dst_path, cdst, sizeof(cdst))) return 0;

#ifdef _WIN32
    HANDLE fh = CreateFileA(cdst, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fh == INVALID_HANDLE_VALUE) {
        kgw_set_error("failed to create backup destination file");
        return 0;
    }
    CloseHandle(fh);
#else
    int flags = O_RDWR | O_CREAT | O_TRUNC;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(cdst, flags, 0600);
    if (fd < 0) {
        kgw_set_error(strerror(errno));
        return 0;
    }
    (void)fchmod(fd, 0600);
    close(fd);
#endif

    sqlite3 *src = NULL;
    sqlite3 *dst = NULL;
    pthread_mutex_lock(&kgw_db_create_mutex);
    int status = sqlite3_open_v2(csrc, &src, SQLITE_OPEN_READONLY, NULL);
    pthread_mutex_unlock(&kgw_db_create_mutex);
    if (status != SQLITE_OK) {
        kgw_set_error(src ? sqlite3_errmsg(src) : "failed to open source db");
        if (src) sqlite3_close(src);
        return 0;
    }
    sqlite3_busy_timeout(src, 5000);
    if (sqlite3_open_v2(cdst, &dst, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, NULL) != SQLITE_OK) {
        kgw_set_error(dst ? sqlite3_errmsg(dst) : "failed to open backup dst db");
        if (dst) sqlite3_close(dst);
        sqlite3_close(src);
        return 0;
    }

    sqlite3_backup *bak = sqlite3_backup_init(dst, "main", src, "main");
    if (!bak) {
        kgw_set_error(sqlite3_errmsg(dst));
        sqlite3_close(dst);
        sqlite3_close(src);
        return 0;
    }
    int step_rc = sqlite3_backup_step(bak, -1);
    int fin_rc = sqlite3_backup_finish(bak);
    if (step_rc != SQLITE_DONE || fin_rc != SQLITE_OK) {
        kgw_set_error(sqlite3_errmsg(dst));
        sqlite3_close(dst);
        sqlite3_close(src);
        return 0;
    }
    char *errmsg = NULL;
    if (sqlite3_exec(dst, "PRAGMA journal_mode = DELETE; PRAGMA synchronous = FULL;", NULL, NULL, &errmsg) != SQLITE_OK) {
        kgw_set_error(errmsg ? errmsg : sqlite3_errmsg(dst));
        if (errmsg) sqlite3_free(errmsg);
        sqlite3_close(dst);
        sqlite3_close(src);
        return 0;
    }
    sqlite3_close(dst);
    sqlite3_close(src);
    (void)kgw_chmod_private(dst_path);
    (void)kgw_sync_path(dst_path);
    return 1;
}

int64_t kgw_flock_open(kgw_slice lock_path) {
    char cpath[4096];
    if (!kgw_copy_cstr(lock_path, cpath, sizeof(cpath))) return -1;
#ifdef _WIN32
    HANDLE h = CreateFileA(cpath, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        kgw_set_error("failed to open lock file");
        return -1;
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ov)) {
        kgw_set_error(GetLastError() == ERROR_LOCK_VIOLATION ? "lock already held by another process" : "LockFileEx failed");
        CloseHandle(h);
        return -1;
    }
    return (int64_t)(uintptr_t)h;
#else
    int flags = O_RDWR | O_CREAT;
#ifdef O_NOFOLLOW
    flags |= O_NOFOLLOW;
#endif
    int fd = open(cpath, flags, 0600);
    if (fd < 0) {
        kgw_set_error(strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        kgw_set_error(errno == EWOULDBLOCK ? "lock already held by another process" : strerror(errno));
        close(fd);
        return -1;
    }
    return (int64_t)fd + 1;
#endif
}

void kgw_flock_close(int64_t handle) {
    if (handle <= 0) return;
#ifdef _WIN32
    HANDLE h = (HANDLE)(uintptr_t)handle;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    (void)UnlockFileEx(h, 0, 1, 0, &ov);
    CloseHandle(h);
#else
    int fd = (int)(handle - 1);
    flock(fd, LOCK_UN);
    close(fd);
#endif
}
