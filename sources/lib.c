#ifndef BINZIP_EXPORTS
#define BINZIP_EXPORTS
#endif
#include "binzip.h"

#define _CRT_SECURE_NO_WARNINGS
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <ctype.h>
#include <time.h>
#include <sys/stat.h>
#include <zlib.h>
#include <windows.h>

#define LOCAL_HEADER_SIG    0x04034b50
#define CENTRAL_DIR_SIG     0x02014b50
#define EOCD_SIG            0x06054b50
#define ENC_HEADER_LEN      12
#define BUFFER_SIZE         (1024 * 1024)
#define TEMP_SUFFIX         ".tmpXXXXXX"

#pragma pack(push, 1)
typedef struct {
    uint32_t signature;
    uint16_t version_needed;
    uint16_t flags;
    uint16_t compression;
    uint16_t mod_time;
    uint16_t mod_date;
    uint32_t crc32;
    uint32_t compressed_size;
    uint32_t uncompressed_size;
    uint16_t filename_len;
    uint16_t extra_len;
} LocalFileHeader;

typedef struct {
    uint32_t signature;
    uint16_t version_made;
    uint16_t version_needed;
    uint16_t flags;
    uint16_t compression;
    uint16_t mod_time;
    uint16_t mod_date;
    uint32_t crc32;
    uint32_t compressed_size;
    uint32_t uncompressed_size;
    uint16_t filename_len;
    uint16_t extra_len;
    uint16_t comment_len;
    uint16_t disk_start;
    uint16_t internal_attrs;
    uint32_t external_attrs;
    uint32_t local_offset;
} CentralDirEntry;

typedef struct {
    uint32_t signature;
    uint16_t disk_num;
    uint16_t cd_disk;
    uint16_t num_entries_disk;
    uint16_t num_entries_total;
    uint32_t cd_size;
    uint32_t cd_offset;
    uint16_t comment_len;
} EOCD;
#pragma pack(pop)

static char last_error[256] = {0};
static void set_err(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vsnprintf(last_error, sizeof(last_error), fmt, args);
    va_end(args);
}

static int crc_first = 1;
static uint32_t crc_table[256];

static void build_crc_table(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int j = 0; j < 8; j++) {
            if (c & 1) c = (c >> 1) ^ 0xEDB88320;
            else c >>= 1;
        }
        crc_table[i] = c;
    }
}

static uint32_t calc_crc32(uint32_t crc, const uint8_t* data, size_t len) {
    if (crc_first) { build_crc_table(); crc_first = 0; }
    crc = ~crc;
    for (size_t i = 0; i < len; i++)
        crc = crc_table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

static uint32_t keys[3];

static void init_keys(const uint8_t* pass, size_t len) {
    keys[0] = 0x12345678;
    keys[1] = 0x23456789;
    keys[2] = 0x34567890;
    for (size_t i = 0; i < len; i++) {
        uint8_t c = pass[i];
        keys[0] = calc_crc32(keys[0], &c, 1);
        keys[1] += keys[0] & 0xFF;
        keys[1] = keys[1] * 134775813 + 1;
        keys[2] = calc_crc32(keys[2], (uint8_t*)&((char){keys[1] >> 24}), 1);
    }
}

static uint8_t decrypt_byte_val(void) {
    uint16_t temp = keys[2] | 2;
    return (uint8_t)((temp * (temp ^ 1)) >> 8);
}

static void update_keys(uint8_t c) {
    keys[0] = calc_crc32(keys[0], &c, 1);
    keys[1] += c & 0xFF;
    keys[1] = keys[1] * 134775813 + 1;
    keys[2] = calc_crc32(keys[2], (uint8_t*)&((char){keys[1] >> 24}), 1);
}

static void enc_buffer(uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint8_t c = data[i];
        data[i] ^= decrypt_byte_val();
        update_keys(c);
    }
}

static void dec_buffer(uint8_t* data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        uint8_t c = data[i] ^ decrypt_byte_val();
        update_keys(c);
        data[i] = c;
    }
}

static int enc_write_header(FILE* f, uint32_t crc, const uint8_t* pass, size_t passlen) {
    uint8_t header[ENC_HEADER_LEN];
    srand((unsigned int)time(NULL));
    for (int i = 0; i < ENC_HEADER_LEN - 1; i++)
        header[i] = (uint8_t)(rand() & 0xFF);
    header[ENC_HEADER_LEN - 1] = (uint8_t)(crc >> 24);
    init_keys(pass, passlen);
    enc_buffer(header, ENC_HEADER_LEN);
    return fwrite(header, 1, ENC_HEADER_LEN, f) == ENC_HEADER_LEN ? BZ_OK : BZ_ERROR;
}

static int dec_read_header(FILE* f, uint32_t expected_crc, const uint8_t* pass, size_t passlen) {
    uint8_t header[ENC_HEADER_LEN];
    if (fread(header, 1, ENC_HEADER_LEN, f) != ENC_HEADER_LEN)
        return BZ_CORRUPT;
    init_keys(pass, passlen);
    dec_buffer(header, ENC_HEADER_LEN);
    uint8_t check = (uint8_t)(expected_crc >> 24);
    if (header[ENC_HEADER_LEN - 1] != check)
        return BZ_WRONGPASS;
    return BZ_OK;
}

static int file_exists(const char* path) {
    return GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
}

static size_t get_file_size(const char* path) {
    WIN32_FILE_ATTRIBUTE_DATA info;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &info))
        return 0;
    return ((size_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
}

static int read_file(const char* path, uint8_t** buf, size_t* size) {
    FILE* f = fopen(path, "rb");
    if (!f) { set_err("Cannot open %s", path); return BZ_ERROR; }
    fseek(f, 0, SEEK_END);
    *size = ftell(f);
    fseek(f, 0, SEEK_SET);
    *buf = (uint8_t*)malloc(*size + 1);
    if (!*buf) { fclose(f); set_err("Out of memory"); return BZ_ERROR; }
    if (fread(*buf, 1, *size, f) != *size) {
        free(*buf); fclose(f); set_err("Read error: %s", path); return BZ_ERROR;
    }
    (*buf)[*size] = 0;
    fclose(f);
    return BZ_OK;
}

static int write_file(const char* path, const uint8_t* buf, size_t size) {
    FILE* f = fopen(path, "wb");
    if (!f) { set_err("Cannot write %s", path); return BZ_ERROR; }
    if (size > 0 && fwrite(buf, 1, size, f) != size) {
        fclose(f); set_err("Write error: %s", path); return BZ_ERROR;
    }
    fclose(f);
    return BZ_OK;
}

static int wildcard_match(const char* str, const char* pat) {
    while (*pat) {
        if (*pat == '*') {
            pat++;
            if (!*pat) return 1;
            while (*str) {
                if (wildcard_match(str, pat)) return 1;
                str++;
            }
            return 0;
        } else if (*pat == '?') {
            if (!*str) return 0;
            str++; pat++;
        } else {
            if (toupper((unsigned char)*str) != toupper((unsigned char)*pat))
                return 0;
            str++; pat++;
        }
    }
    return *str == 0;
}

static int collect_files_cb(const char* dir, int recursive, char*** files, int* count, int* cap) {
    char pattern[MAX_PATH];
    snprintf(pattern, sizeof(pattern), "%s\\*", dir);
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pattern, &fd);
    if (h == INVALID_HANDLE_VALUE) return BZ_OK;
    do {
        if (strcmp(fd.cFileName, ".") == 0 || strcmp(fd.cFileName, "..") == 0)
            continue;
        char full[MAX_PATH];
        snprintf(full, sizeof(full), "%s\\%s", dir, fd.cFileName);
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            if (recursive)
                collect_files_cb(full, recursive, files, count, cap);
            continue;
        }
        if (*count >= *cap) {
            *cap *= 2;
            *files = (char**)realloc(*files, *cap * sizeof(char*));
        }
        (*files)[*count] = _strdup(full);
        (*count)++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
    return BZ_OK;
}

static int collect_files(const char* dir, int recursive, char*** files, int* count) {
    int cap = 128;
    *files = (char**)malloc(cap * sizeof(char*));
    *count = 0;
    return collect_files_cb(dir, recursive, files, count, &cap);
}

static int dos_date_time(uint16_t* date, uint16_t* time) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    *date = (uint16_t)(((st.wYear - 1980) << 9) | (st.wMonth << 5) | st.wDay);
    *time = (uint16_t)((st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2));
    return BZ_OK;
}

static int compress_data(const uint8_t* in, size_t in_size, uint8_t** out, size_t* out_size, int level) {
    if (level <= 0) {
        *out = (uint8_t*)malloc(in_size);
        memcpy(*out, in, in_size);
        *out_size = in_size;
        return BZ_OK;
    }
    z_stream strm = {0};
    if (deflateInit2(&strm, level, Z_DEFLATED, -15, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        set_err("deflateInit failed"); return BZ_ERROR;
    }
    size_t max_out = deflateBound(&strm, in_size);
    *out = (uint8_t*)malloc(max_out);
    strm.next_in = (Bytef*)in;
    strm.avail_in = in_size;
    strm.next_out = *out;
    strm.avail_out = max_out;
    int ret = deflate(&strm, Z_FINISH);
    *out_size = strm.total_out;
    deflateEnd(&strm);
    if (ret != Z_STREAM_END) {
        free(*out); set_err("Compression failed"); return BZ_ERROR;
    }
    return BZ_OK;
}

static int decompress_data(const uint8_t* in, size_t in_size, uint8_t* out, size_t* out_size) {
    z_stream strm = {0};
    if (inflateInit2(&strm, -15) != Z_OK) {
        set_err("inflateInit failed"); return BZ_ERROR;
    }
    strm.next_in = (Bytef*)in;
    strm.avail_in = in_size;
    strm.next_out = out;
    strm.avail_out = *out_size;
    int ret = inflate(&strm, Z_FINISH);
    *out_size = strm.total_out;
    inflateEnd(&strm);
    if (ret != Z_STREAM_END) {
        set_err("Decompression failed"); return BZ_ERROR;
    }
    return BZ_OK;
}

static int read_eocd(FILE* f, EOCD* eocd) {
    fseek(f, 0, SEEK_END);
    long file_size = ftell(f);
    if (file_size < 22) { set_err("File too small for ZIP"); return BZ_CORRUPT; }
    long search_start = file_size - 65557;
    if (search_start < 0) search_start = 0;
    fseek(f, search_start, SEEK_SET);
    char* buf = (char*)malloc(file_size - search_start);
    if (!buf) { set_err("Out of memory"); return BZ_ERROR; }
    size_t read = fread(buf, 1, file_size - search_start, f);
    int found = 0;
    for (long i = read - 22; i >= 0; i--) {
        if (*(uint32_t*)(buf + i) == EOCD_SIG) {
            memcpy(eocd, buf + i, 22);
            found = 1;
            break;
        }
    }
    free(buf);
    if (!found) { set_err("EOCD not found"); return BZ_CORRUPT; }
    return BZ_OK;
}

static int read_central_dir(FILE* f, EOCD* eocd, CentralDirEntry** entries) {
    *entries = NULL;
    if (eocd->num_entries_total == 0) return BZ_OK;
    *entries = (CentralDirEntry*)calloc(eocd->num_entries_total, sizeof(CentralDirEntry));
    if (!*entries) { set_err("Out of memory"); return BZ_ERROR; }
    fseek(f, eocd->cd_offset, SEEK_SET);
    for (int i = 0; i < eocd->num_entries_total; i++) {
        CentralDirEntry* e = &(*entries)[i];
        if (fread(e, sizeof(CentralDirEntry), 1, f) != 1) {
            set_err("Failed to read central dir entry %d", i);
            free(*entries); *entries = NULL; return BZ_CORRUPT;
        }
        if (e->signature != CENTRAL_DIR_SIG) {
            set_err("Bad central dir signature at entry %d", i);
            free(*entries); *entries = NULL; return BZ_CORRUPT;
        }
        fseek(f, e->filename_len + e->extra_len + e->comment_len, SEEK_CUR);
    }
    return BZ_OK;
}

static int read_filename_at_offset(FILE* f, uint32_t offset, char** name) {
    fseek(f, offset, SEEK_SET);
    LocalFileHeader lh;
    if (fread(&lh, sizeof(lh), 1, f) != 1) return BZ_CORRUPT;
    if (lh.signature != LOCAL_HEADER_SIG) return BZ_CORRUPT;
    *name = (char*)malloc(lh.filename_len + 1);
    if (fread(*name, 1, lh.filename_len, f) != lh.filename_len) {
        free(*name); return BZ_CORRUPT;
    }
    (*name)[lh.filename_len] = 0;
    return BZ_OK;
}

static int match_any_pattern(const char* name, const char* const* patterns, int count) {
    for (int i = 0; i < count; i++)
        if (wildcard_match(name, patterns[i])) return 1;
    return 0;
}

static int copy_raw_entry(FILE* src, FILE* dst, uint32_t local_offset, uint32_t comp_size, uint32_t extra_len) {
    fseek(src, local_offset, SEEK_SET);
    LocalFileHeader lh;
    if (fread(&lh, sizeof(lh), 1, src) != 1) return BZ_ERROR;
    size_t header_total = sizeof(LocalFileHeader) + lh.filename_len + lh.extra_len;
    fseek(src, local_offset, SEEK_SET);
    uint8_t* buf = (uint8_t*)malloc(header_total + comp_size);
    if (!buf) return BZ_ERROR;
    if (fread(buf, 1, header_total + comp_size, src) != header_total + comp_size) {
        free(buf); return BZ_ERROR;
    }
    if (fwrite(buf, 1, header_total + comp_size, dst) != header_total + comp_size) {
        free(buf); return BZ_ERROR;
    }
    free(buf);
    return BZ_OK;
}

static void make_temp_name(const char* src, char* dst, size_t dst_sz) {
    snprintf(dst, dst_sz, "%s.tmp", src);
}

int bz_create(const char* archive, const char* const* files, int count,
              int level, int recursive, const char* pass) {
    if (!archive || !files || count <= 0) {
        set_err("Invalid arguments"); return BZ_ERROR;
    }
    char** all_files = NULL;
    int all_count = 0;
    for (int i = 0; i < count; i++) {
        DWORD attr = GetFileAttributesA(files[i]);
        if (attr == INVALID_FILE_ATTRIBUTES) {
            set_err("File not found: %s", files[i]); return BZ_ERROR;
        }
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            char** sub = NULL;
            int sub_count;
            if (collect_files(files[i], recursive, &sub, &sub_count) != BZ_OK)
                return BZ_ERROR;
            all_files = (char**)realloc(all_files, (all_count + sub_count) * sizeof(char*));
            for (int j = 0; j < sub_count; j++)
                all_files[all_count++] = sub[j];
            free(sub);
        } else {
            all_files = (char**)realloc(all_files, (all_count + 1) * sizeof(char*));
            all_files[all_count++] = _strdup(files[i]);
        }
    }
    if (all_count == 0) {
        set_err("No files to archive");
        free(all_files); return BZ_ERROR;
    }
    FILE* f = fopen(archive, "wb");
    if (!f) { set_err("Cannot create %s", archive); free(all_files); return BZ_ERROR; }

    uint32_t* crc_values = (uint32_t*)calloc(all_count, sizeof(uint32_t));
    size_t* comp_sizes = (size_t*)calloc(all_count, sizeof(size_t));
    size_t* uncomp_sizes = (size_t*)calloc(all_count, sizeof(size_t));
    uint32_t* local_offsets = (uint32_t*)calloc(all_count, sizeof(uint32_t));
    int* comp_methods = (int*)calloc(all_count, sizeof(int));
    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;

    for (int i = 0; i < all_count; i++) {
        local_offsets[i] = ftell(f);
        uint8_t* data; size_t data_size;
        if (read_file(all_files[i], &data, &data_size) != BZ_OK) {
            fclose(f); free(all_files); free(crc_values); free(comp_sizes);
            free(uncomp_sizes); free(local_offsets); free(comp_methods);
            return BZ_ERROR;
        }
        uint32_t crc = calc_crc32(0, data, data_size);
        crc_values[i] = crc;
        uncomp_sizes[i] = data_size;

        uint8_t* comp_data; size_t comp_size;
        int cmethod = 0;
        if (level > 0 && data_size > 0) {
            if (compress_data(data, data_size, &comp_data, &comp_size, level) == BZ_OK && comp_size < data_size) {
                cmethod = 8;
            } else {
                if (comp_data) free(comp_data);
                comp_data = (uint8_t*)malloc(data_size);
                memcpy(comp_data, data, data_size);
                comp_size = data_size;
            }
        } else {
            comp_data = (uint8_t*)malloc(data_size);
            memcpy(comp_data, data, data_size);
            comp_size = data_size;
        }
        comp_sizes[i] = comp_size;
        comp_methods[i] = cmethod;

        const char* relname = all_files[i];
        uint16_t fname_len = (uint16_t)strlen(relname);
        uint16_t mod_time, mod_date;
        dos_date_time(&mod_time, &mod_date);

        uint16_t flags = has_pass ? 1 : 0;
        LocalFileHeader lh;
        lh.signature = LOCAL_HEADER_SIG;
        lh.version_needed = 20;
        lh.flags = flags;
        lh.compression = (uint16_t)cmethod;
        lh.mod_time = mod_time;
        lh.mod_date = mod_date;
        lh.crc32 = crc;
        lh.compressed_size = (uint32_t)comp_size;
        lh.uncompressed_size = (uint32_t)data_size;
        lh.filename_len = fname_len;
        lh.extra_len = 0;

        fwrite(&lh, sizeof(lh), 1, f);
        fwrite(relname, 1, fname_len, f);

        if (has_pass) {
            enc_write_header(f, crc, (uint8_t*)pass, passlen);
            enc_buffer(comp_data, comp_size);
        }
        fwrite(comp_data, 1, comp_size, f);

        free(data);
        free(comp_data);
    }

    uint32_t cd_offset = ftell(f);
    for (int i = 0; i < all_count; i++) {
        const char* relname = all_files[i];
        uint16_t fname_len = (uint16_t)strlen(relname);
        uint16_t mod_time, mod_date;
        dos_date_time(&mod_time, &mod_date);

        uint16_t flags = has_pass ? 1 : 0;
        CentralDirEntry ce;
        memset(&ce, 0, sizeof(ce));
        ce.signature = CENTRAL_DIR_SIG;
        ce.version_made = 20;
        ce.version_needed = 20;
        ce.flags = flags;
        ce.compression = (uint16_t)comp_methods[i];
        ce.mod_time = mod_time;
        ce.mod_date = mod_date;
        ce.crc32 = crc_values[i];
        ce.compressed_size = (uint32_t)comp_sizes[i];
        ce.uncompressed_size = (uint32_t)uncomp_sizes[i];
        ce.filename_len = fname_len;
        ce.local_offset = local_offsets[i];
        fwrite(&ce, sizeof(ce), 1, f);
        fwrite(relname, 1, fname_len, f);
    }

    uint32_t cd_size = ftell(f) - cd_offset;
    EOCD eocd;
    memset(&eocd, 0, sizeof(eocd));
    eocd.signature = EOCD_SIG;
    eocd.num_entries_disk = (uint16_t)all_count;
    eocd.num_entries_total = (uint16_t)all_count;
    eocd.cd_size = cd_size;
    eocd.cd_offset = cd_offset;
    fwrite(&eocd, sizeof(eocd), 1, f);

    fclose(f);

    for (int i = 0; i < all_count; i++) free(all_files[i]);
    free(all_files);
    free(crc_values);
    free(comp_sizes);
    free(uncomp_sizes);
    free(local_offsets);
    free(comp_methods);
    return BZ_OK;
}

int bz_extract(const char* archive, const char* output, const char* pass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;

    for (int i = 0; i < eocd.num_entries_total; i++) {
        CentralDirEntry* e = &entries[i];
        fseek(f, e->local_offset, SEEK_SET);
        LocalFileHeader lh;
        if (fread(&lh, sizeof(lh), 1, f) != 1) continue;
        if (lh.signature != LOCAL_HEADER_SIG) continue;
        char* fname = (char*)malloc(lh.filename_len + 1);
        if (fread(fname, 1, lh.filename_len, f) != lh.filename_len) { free(fname); continue; }
        fname[lh.filename_len] = 0;
        if (lh.extra_len > 0) fseek(f, lh.extra_len, SEEK_CUR);

        int encrypted = lh.flags & 1;
        uint32_t comp_size = lh.compressed_size;
        uint32_t uncomp_size = lh.uncompressed_size;

        if (encrypted && !has_pass) { free(fname); continue; }

        size_t read_size = comp_size;
        if (encrypted) read_size += ENC_HEADER_LEN;

        uint8_t* comp_data = (uint8_t*)malloc(read_size);
        if (fread(comp_data, 1, read_size, f) != read_size) { free(comp_data); free(fname); continue; }

        if (encrypted) {
            uint8_t enc_check[ENC_HEADER_LEN];
            memcpy(enc_check, comp_data, ENC_HEADER_LEN);
            init_keys((uint8_t*)pass, passlen);
            dec_buffer(enc_check, ENC_HEADER_LEN);
            if (enc_check[ENC_HEADER_LEN - 1] != (uint8_t)(lh.crc32 >> 24)) {
                free(comp_data); free(fname); free(entries); fclose(f);
                set_err("Wrong password"); return BZ_WRONGPASS;
            }
            init_keys((uint8_t*)pass, passlen);
            dec_buffer(comp_data, read_size);
            read_size -= ENC_HEADER_LEN;
            memmove(comp_data, comp_data + ENC_HEADER_LEN, read_size);
        }

        uint8_t* uncomp_data = NULL;
        size_t actual_uncomp = uncomp_size;
        if (lh.compression == 8) {
            uncomp_data = (uint8_t*)malloc(uncomp_size);
            if (decompress_data(comp_data, read_size, uncomp_data, &actual_uncomp) != BZ_OK) {
                free(comp_data); free(fname);
                if (uncomp_data) free(uncomp_data);
                free(entries); fclose(f);
                return BZ_ERROR;
            }
        } else {
            uncomp_data = comp_data;
            comp_data = NULL;
        }

        char outpath[MAX_PATH];
        if (output && *output)
            snprintf(outpath, sizeof(outpath), "%s\\%s", output, fname);
        else
            snprintf(outpath, sizeof(outpath), "%s", fname);

        char* slash = strrchr(outpath, '\\');
        if (slash) {
            *slash = 0;
            CreateDirectoryA(outpath, NULL);
            *slash = '\\';
        } else {
            char* fslash = strrchr(outpath, '/');
            if (fslash) { *fslash = 0; CreateDirectoryA(outpath, NULL); *fslash = '/'; }
        }

        write_file(outpath, uncomp_data ? uncomp_data : comp_data, actual_uncomp);
        if (uncomp_data) free(uncomp_data);
        if (comp_data) free(comp_data);
        free(fname);
    }

    free(entries);
    fclose(f);
    return BZ_OK;
}

int bz_list(const char* archive, const char* pass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    printf("Archive: %s\n", archive);
    printf("Files: %d\n", eocd.num_entries_total);
    printf("%-50s %10s %10s %5s %s\n", "Name", "Original", "Compressed", "Ratio", "CRC32");
    printf("----------------------------------------------------------------------\n");
    size_t total_uncomp = 0, total_comp = 0;
    for (int i = 0; i < eocd.num_entries_total; i++) {
        char* fname = NULL;
        read_filename_at_offset(f, entries[i].local_offset, &fname);
        if (!fname) continue;
        uint32_t uncomp = entries[i].uncompressed_size;
        uint32_t comp = entries[i].compressed_size;
        total_uncomp += uncomp;
        total_comp += comp;
        int ratio = uncomp > 0 ? (int)((uncomp - comp) * 100 / uncomp) : 0;
        printf("%-50s %10u %10u %4d%% %08X\n", fname, uncomp, comp, ratio, entries[i].crc32);
        free(fname);
    }
    printf("----------------------------------------------------------------------\n");
    printf("%-50s %10zu %10zu %4d%%\n", "Total", total_uncomp, total_comp,
           total_uncomp > 0 ? (int)((total_uncomp - total_comp) * 100 / total_uncomp) : 0);
    free(entries);
    fclose(f);
    return BZ_OK;
}

int bz_info(const char* archive, const char* pass, BZArchiveInfo* info) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    memset(info, 0, sizeof(*info));
    info->file_count = eocd.num_entries_total;
    if (info->file_count > 0) {
        info->filenames = (char**)calloc(info->file_count, sizeof(char*));
        info->uncomp_sizes = (size_t*)calloc(info->file_count, sizeof(size_t));
        info->comp_sizes = (size_t*)calloc(info->file_count, sizeof(size_t));
        info->crc32s = (uint32_t*)calloc(info->file_count, sizeof(uint32_t));
        for (int i = 0; i < info->file_count; i++) {
            char* fname = NULL;
            read_filename_at_offset(f, entries[i].local_offset, &fname);
            info->filenames[i] = fname ? fname : _strdup("(unknown)");
            info->uncomp_sizes[i] = entries[i].uncompressed_size;
            info->comp_sizes[i] = entries[i].compressed_size;
            info->crc32s[i] = entries[i].crc32;
            info->total_uncomp += entries[i].uncompressed_size;
            info->total_comp += entries[i].compressed_size;
            if (entries[i].flags & 1) info->encrypted = 1;
        }
    }
    free(entries);
    fclose(f);
    return BZ_OK;
}

void bz_free_info(BZArchiveInfo* info) {
    if (!info) return;
    for (int i = 0; i < info->file_count; i++)
        free(info->filenames[i]);
    free(info->filenames);
    free(info->uncomp_sizes);
    free(info->comp_sizes);
    free(info->crc32s);
    free(info->comment);
    memset(info, 0, sizeof(*info));
}

static int temp_copy_modify(const char* archive, const char* pass,
    int (*filter)(CentralDirEntry*, int, void*), void* filter_ctx,
    int (*write_extra)(FILE*, void*), void* write_ctx)
{
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    char tmppath[MAX_PATH];
    make_temp_name(archive, tmppath, sizeof(tmppath));
    FILE* t = fopen(tmppath, "wb");
    if (!t) { set_err("Cannot create temp file"); free(entries); fclose(f); return BZ_ERROR; }

    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;
    int* skip = (int*)calloc(eocd.num_entries_total, sizeof(int));

    CentralDirEntry* new_entries = (CentralDirEntry*)calloc(eocd.num_entries_total + 64, sizeof(CentralDirEntry));
    int new_count = 0;

    for (int i = 0; i < eocd.num_entries_total; i++) {
        if (filter && filter(&entries[i], i, filter_ctx)) {
            skip[i] = 1;
            continue;
        }
        uint32_t local_off = entries[i].local_offset;
        uint32_t comp_size = entries[i].compressed_size;
        CentralDirEntry* e = &entries[i];

        fseek(f, local_off, SEEK_SET);
        LocalFileHeader lh;
        if (fread(&lh, sizeof(lh), 1, f) != 1) { continue; }
        size_t hdr_sz = sizeof(LocalFileHeader) + lh.filename_len + lh.extra_len;
        size_t data_sz = comp_size;
        if (lh.flags & 1) data_sz += ENC_HEADER_LEN;

        fseek(f, local_off, SEEK_SET);
        uint8_t* block = (uint8_t*)malloc(hdr_sz + data_sz);
        if (fread(block, 1, hdr_sz + data_sz, f) != hdr_sz + data_sz) {
            free(block); continue;
        }

        uint32_t new_offset = ftell(t);
        fwrite(block, 1, hdr_sz + data_sz, t);
        free(block);

        memcpy(&new_entries[new_count], e, sizeof(CentralDirEntry));
        new_entries[new_count].local_offset = new_offset;
        new_count++;
    }

    if (write_extra) {
        if (write_extra(t, write_ctx) != BZ_OK) {
            fclose(t); fclose(f); free(entries); free(skip); free(new_entries);
            remove(tmppath); return BZ_ERROR;
        }
    }

    uint32_t cd_offset = ftell(t);
    for (int i = 0; i < new_count; i++) {
        fwrite(&new_entries[i], sizeof(CentralDirEntry), 1, t);
        char* fname = NULL;
        read_filename_at_offset(f, new_entries[i].local_offset, &fname);
        if (fname) {
            fwrite(fname, 1, strlen(fname), t);
            free(fname);
        }
    }
    uint32_t cd_size = ftell(t) - cd_offset;

    EOCD ne;
    memset(&ne, 0, sizeof(ne));
    ne.signature = EOCD_SIG;
    ne.num_entries_disk = (uint16_t)new_count;
    ne.num_entries_total = (uint16_t)new_count;
    ne.cd_size = cd_size;
    ne.cd_offset = cd_offset;
    fwrite(&ne, sizeof(ne), 1, t);

    fclose(t);
    fclose(f);
    free(entries);
    free(skip);
    free(new_entries);

    if (!remove(archive)) {
        if (rename(tmppath, archive)) {
            set_err("Cannot rename temp file"); return BZ_ERROR;
        }
    } else {
        set_err("Cannot remove original"); return BZ_ERROR;
    }
    return BZ_OK;
}

int bz_delete(const char* archive, const char* const* patterns, int count) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    char tmppath[MAX_PATH];
    make_temp_name(archive, tmppath, sizeof(tmppath));
    FILE* t = fopen(tmppath, "wb");
    if (!t) { free(entries); fclose(f); set_err("Cannot create temp"); return BZ_ERROR; }

    int* skip = (int*)calloc(eocd.num_entries_total, sizeof(int));
    char** saved_fnames = (char**)calloc(eocd.num_entries_total, sizeof(char*));
    int deleted = 0;

    for (int i = 0; i < eocd.num_entries_total; i++) {
        read_filename_at_offset(f, entries[i].local_offset, &saved_fnames[i]);
        if (!saved_fnames[i]) { skip[i] = 1; continue; }
        if (match_any_pattern(saved_fnames[i], patterns, count)) {
            skip[i] = 1; deleted++; free(saved_fnames[i]); saved_fnames[i] = NULL; continue;
        }
    }

    if (deleted == 0) {
        fclose(t); fclose(f); free(entries); free(skip);
        for(int i=0;i<eocd.num_entries_total;i++) free(saved_fnames[i]); free(saved_fnames);
        remove(tmppath);
        set_err("No files matched"); return BZ_NOTFOUND;
    }

    for (int i = 0; i < eocd.num_entries_total; i++) {
        if (skip[i]) continue;
        uint32_t new_off = ftell(t);
        copy_raw_entry(f, t, entries[i].local_offset, entries[i].compressed_size, 0);
        entries[i].local_offset = new_off;
    }

    uint32_t cd_offset = ftell(t);
    for (int i = 0; i < eocd.num_entries_total; i++) {
        if (skip[i]) continue;
        fwrite(&entries[i], sizeof(CentralDirEntry), 1, t);
        if (saved_fnames[i]) fwrite(saved_fnames[i], 1, entries[i].filename_len, t);
    }

    uint32_t cd_size = ftell(t) - cd_offset;
    EOCD ne;
    memset(&ne, 0, sizeof(ne));
    ne.signature = EOCD_SIG;
    ne.num_entries_disk = (uint16_t)(eocd.num_entries_total - deleted);
    ne.num_entries_total = (uint16_t)(eocd.num_entries_total - deleted);
    ne.cd_size = cd_size;
    ne.cd_offset = cd_offset;
    fwrite(&ne, sizeof(ne), 1, t);

    fclose(t); fclose(f);
    for(int i=0;i<eocd.num_entries_total;i++) free(saved_fnames[i]);
    free(saved_fnames);
    free(entries); free(skip);
    remove(archive);
    rename(tmppath, archive);
    return BZ_OK;
}

int bz_add(const char* archive, const char* const* files, int count,
           int level, const char* pass) {
    if (!file_exists(archive)) {
        return bz_create(archive, files, count, level, 0, pass);
    }

    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    char** saved_fnames = (char**)calloc(eocd.num_entries_total, sizeof(char*));
    for (int i = 0; i < eocd.num_entries_total; i++)
        read_filename_at_offset(f, entries[i].local_offset, &saved_fnames[i]);

    fclose(f);

    char tmppath[MAX_PATH];
    make_temp_name(archive, tmppath, sizeof(tmppath));
    FILE* t = fopen(tmppath, "wb");
    if (!t) { free(entries); for(int i=0;i<eocd.num_entries_total;i++) free(saved_fnames[i]); free(saved_fnames); set_err("Cannot create temp"); return BZ_ERROR; }

    f = fopen(archive, "rb");
    for (int i = 0; i < eocd.num_entries_total; i++) {
        uint32_t new_off = ftell(t);
        copy_raw_entry(f, t, entries[i].local_offset, entries[i].compressed_size, 0);
        entries[i].local_offset = new_off;
    }

    int old_count = eocd.num_entries_total;
    CentralDirEntry* new_entries = (CentralDirEntry*)realloc(entries, (old_count + count) * sizeof(CentralDirEntry));
    if (!new_entries) { free(entries); fclose(f); fclose(t); for(int i=0;i<old_count;i++) free(saved_fnames[i]); free(saved_fnames); remove(tmppath); return BZ_ERROR; }
    entries = new_entries;

    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;

    for (int i = 0; i < count; i++) {
        uint8_t* data; size_t data_size;
        if (read_file(files[i], &data, &data_size) != BZ_OK) {
            fclose(f); fclose(t); free(entries); for(int i=0;i<old_count;i++) free(saved_fnames[i]); free(saved_fnames); remove(tmppath); return BZ_ERROR;
        }
        uint32_t crc = calc_crc32(0, data, data_size);
        uint8_t* comp_data; size_t comp_size;
        int cmethod = 0;
        if (level > 0 && data_size > 0) {
            if (compress_data(data, data_size, &comp_data, &comp_size, level) == BZ_OK && comp_size < data_size) {
                cmethod = 8;
            } else {
                if (comp_data) free(comp_data);
                comp_data = (uint8_t*)malloc(data_size);
                memcpy(comp_data, data, data_size); comp_size = data_size;
            }
        } else {
            comp_data = (uint8_t*)malloc(data_size);
            memcpy(comp_data, data, data_size); comp_size = data_size;
        }

        uint32_t local_off = ftell(t);
        uint16_t mod_time, mod_date;
        dos_date_time(&mod_time, &mod_date);
        uint16_t fname_len = (uint16_t)strlen(files[i]);

        LocalFileHeader lh;
        lh.signature = LOCAL_HEADER_SIG;
        lh.version_needed = 20;
        lh.flags = has_pass ? 1 : 0;
        lh.compression = (uint16_t)cmethod;
        lh.mod_time = mod_time;
        lh.mod_date = mod_date;
        lh.crc32 = crc;
        lh.compressed_size = (uint32_t)comp_size;
        lh.uncompressed_size = (uint32_t)data_size;
        lh.filename_len = fname_len;
        lh.extra_len = 0;
        fwrite(&lh, sizeof(lh), 1, t);
        fwrite(files[i], 1, fname_len, t);
        if (has_pass) {
            enc_write_header(t, crc, (uint8_t*)pass, passlen);
            enc_buffer(comp_data, comp_size);
        }
        fwrite(comp_data, 1, comp_size, t);

        CentralDirEntry ce;
        memset(&ce, 0, sizeof(ce));
        ce.signature = CENTRAL_DIR_SIG;
        ce.version_made = 20;
        ce.version_needed = 20;
        ce.flags = has_pass ? 1 : 0;
        ce.compression = (uint16_t)cmethod;
        ce.mod_time = mod_time;
        ce.mod_date = mod_date;
        ce.crc32 = crc;
        ce.compressed_size = (uint32_t)comp_size;
        ce.uncompressed_size = (uint32_t)data_size;
        ce.filename_len = fname_len;
        ce.local_offset = local_off;
        memcpy(&entries[old_count + i], &ce, sizeof(CentralDirEntry));

        free(data);
        free(comp_data);
    }

    int new_total = old_count + count;
    uint32_t cd_offset = ftell(t);
    for (int i = 0; i < new_total; i++) {
        fwrite(&entries[i], sizeof(CentralDirEntry), 1, t);
        if (i < old_count) {
            if (saved_fnames[i]) fwrite(saved_fnames[i], 1, entries[i].filename_len, t);
        } else {
            fwrite(files[i - old_count], 1, entries[i].filename_len, t);
        }
    }
    uint32_t cd_size = ftell(t) - cd_offset;
    EOCD ne;
    memset(&ne, 0, sizeof(ne));
    ne.signature = EOCD_SIG;
    ne.num_entries_disk = (uint16_t)new_total;
    ne.num_entries_total = (uint16_t)new_total;
    ne.cd_size = cd_size;
    ne.cd_offset = cd_offset;
    fwrite(&ne, sizeof(ne), 1, t);

    fclose(f); fclose(t);
    for(int i=0;i<old_count;i++) free(saved_fnames[i]);
    free(saved_fnames);
    free(entries);
    remove(archive);
    rename(tmppath, archive);
    return BZ_OK;
}

int bz_extract_file(const char* archive, const char* file, const char* pass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    int found = -1;
    for (int i = 0; i < eocd.num_entries_total; i++) {
        char* fname = NULL;
        read_filename_at_offset(f, entries[i].local_offset, &fname);
        if (fname && strcmp(fname, file) == 0) { found = i; free(fname); break; }
        free(fname);
    }
    if (found < 0) { free(entries); fclose(f); set_err("File not found: %s", file); return BZ_NOTFOUND; }

    CentralDirEntry* e = &entries[found];
    fseek(f, e->local_offset, SEEK_SET);
    LocalFileHeader lh;
    fread(&lh, sizeof(lh), 1, f);
    fseek(f, lh.filename_len + lh.extra_len, SEEK_CUR);

    int encrypted = lh.flags & 1;
    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;

    size_t data_sz = lh.compressed_size;
    if (encrypted) data_sz += ENC_HEADER_LEN;
    uint8_t* comp_data = (uint8_t*)malloc(data_sz);
    fread(comp_data, 1, data_sz, f);

    if (encrypted) {
        if (!has_pass) {
            free(comp_data); free(entries); fclose(f); set_err("Password required"); return BZ_WRONGPASS;
        }
        uint8_t enc_check[ENC_HEADER_LEN];
        memcpy(enc_check, comp_data, ENC_HEADER_LEN);
        init_keys((uint8_t*)pass, passlen);
        dec_buffer(enc_check, ENC_HEADER_LEN);
        if (enc_check[ENC_HEADER_LEN - 1] != (uint8_t)(lh.crc32 >> 24)) {
            free(comp_data); free(entries); fclose(f); set_err("Wrong password"); return BZ_WRONGPASS;
        }
        init_keys((uint8_t*)pass, passlen);
        dec_buffer(comp_data, data_sz);
        data_sz -= ENC_HEADER_LEN;
        memmove(comp_data, comp_data + ENC_HEADER_LEN, data_sz);
    }

    size_t uncomp_bytes = lh.uncompressed_size;
    uint8_t* data = NULL;
    if (lh.compression == 8) {
        data = (uint8_t*)malloc(uncomp_bytes);
        if (decompress_data(comp_data, data_sz, data, &uncomp_bytes) != BZ_OK) {
            free(comp_data); free(entries); fclose(f); free(data); return BZ_ERROR;
        }
    } else {
        data = comp_data;
        comp_data = NULL;
    }

    write_file(file, data, uncomp_bytes);
    if (data) free(data);
    if (comp_data) free(comp_data);
    free(entries);
    fclose(f);
    return BZ_OK;
}

int bz_move(const char* archive, const char* const* files, int count,
            int level, int recursive, const char* pass) {
    int ret = bz_create(archive, files, count, level, recursive, pass);
    if (ret != BZ_OK) return ret;
    for (int i = 0; i < count; i++) {
        DWORD attr = GetFileAttributesA(files[i]);
        if (attr == INVALID_FILE_ATTRIBUTES) continue;
        if (attr & FILE_ATTRIBUTE_DIRECTORY) {
            char** file_list; int file_count;
            if (collect_files(files[i], recursive, &file_list, &file_count) == BZ_OK) {
                for (int j = 0; j < file_count; j++) {
                    DeleteFileA(file_list[j]); free(file_list[j]);
                }
                free(file_list);
            }
            RemoveDirectoryA(files[i]);
        } else {
            DeleteFileA(files[i]);
        }
    }
    return BZ_OK;
}

int bz_verify(const char* archive, const char* pass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;
    int errors = 0;

    for (int i = 0; i < eocd.num_entries_total; i++) {
        char* fname = NULL;
        read_filename_at_offset(f, entries[i].local_offset, &fname);
        printf("Verifying: %s ... ", fname ? fname : "(unknown)");

        fseek(f, entries[i].local_offset, SEEK_SET);
        LocalFileHeader lh;
        fread(&lh, sizeof(lh), 1, f);
        fseek(f, lh.filename_len + lh.extra_len, SEEK_CUR);

        uint32_t data_sz = lh.compressed_size;
        if (lh.flags & 1) data_sz += ENC_HEADER_LEN;
        uint8_t* comp_data = (uint8_t*)malloc(data_sz);
        fread(comp_data, 1, data_sz, f);

        if (lh.flags & 1) {
            init_keys((uint8_t*)pass, passlen);
            dec_buffer(comp_data, data_sz);
            data_sz -= ENC_HEADER_LEN;
            memmove(comp_data, comp_data + ENC_HEADER_LEN, data_sz);
        }

        uint8_t* data = NULL;
        size_t actual = lh.uncompressed_size;
        if (lh.compression == 8) {
            data = (uint8_t*)malloc(actual);
            if (decompress_data(comp_data, data_sz, data, &actual) != BZ_OK) {
                printf("BAD (decompression failed)\n"); errors++; free(comp_data); free(fname); continue;
            }
        } else {
            data = comp_data;
            comp_data = NULL;
        }

        uint32_t crc = calc_crc32(0, data, actual);
        if (crc == lh.crc32) {
            printf("OK\n");
        } else {
            printf("CRC MISMATCH (expected %08X, got %08X)\n", lh.crc32, crc);
            errors++;
        }

        if (data) free(data);
        if (comp_data) free(comp_data);
        free(fname);
    }

    free(entries);
    fclose(f);
    if (errors > 0) { set_err("%d file(s) failed verification", errors); return BZ_ERROR; }
    return BZ_OK;
}

int bz_rename(const char* archive, const char* oldname, const char* newname) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    char** fnames = (char**)calloc(eocd.num_entries_total, sizeof(char*));
    for (int i = 0; i < eocd.num_entries_total; i++)
        read_filename_at_offset(f, entries[i].local_offset, &fnames[i]);

    int found = -1;
    for (int i = 0; i < eocd.num_entries_total; i++) {
        if (fnames[i] && strcmp(fnames[i], oldname) == 0) { found = i; break; }
    }
    if (found < 0) {
        for (int i=0; i<eocd.num_entries_total; i++) free(fnames[i]);
        free(fnames); free(entries); fclose(f);
        set_err("File not found: %s", oldname); return BZ_NOTFOUND;
    }

    char tmppath[MAX_PATH];
    make_temp_name(archive, tmppath, sizeof(tmppath));
    FILE* t = fopen(tmppath, "wb");
    if (!t) {
        for (int i=0; i<eocd.num_entries_total; i++) free(fnames[i]);
        free(fnames); free(entries); fclose(f);
        set_err("Cannot create temp"); return BZ_ERROR;
    }

    for (int i = 0; i < eocd.num_entries_total; i++) {
        fseek(f, entries[i].local_offset, SEEK_SET);
        LocalFileHeader lh;
        fread(&lh, sizeof(lh), 1, f);
        fseek(f, lh.filename_len + lh.extra_len, SEEK_CUR);

        uint32_t data_sz = lh.compressed_size;
        if (lh.flags & 1) data_sz += ENC_HEADER_LEN;
        int is_target = (i == found);

        uint32_t new_offset = ftell(t);
        lh.filename_len = is_target ? (uint16_t)strlen(newname) : lh.filename_len;

        fwrite(&lh, sizeof(lh), 1, t);
        fwrite(is_target ? newname : fnames[i], 1, lh.filename_len, t);

        if (is_target) {
            free(fnames[i]);
            fnames[i] = _strdup(newname);
        }

        uint8_t* data_block = (uint8_t*)malloc(data_sz);
        fread(data_block, 1, data_sz, f);
        fwrite(data_block, 1, data_sz, t);
        free(data_block);

        entries[i].local_offset = new_offset;
        if (is_target) entries[i].filename_len = (uint16_t)strlen(newname);
    }

    uint32_t cd_offset = ftell(t);
    for (int i = 0; i < eocd.num_entries_total; i++) {
        fwrite(&entries[i], sizeof(CentralDirEntry), 1, t);
        if (fnames[i]) fwrite(fnames[i], 1, entries[i].filename_len, t);
    }
    uint32_t cd_size = ftell(t) - cd_offset;
    EOCD ne;
    memset(&ne, 0, sizeof(ne));
    ne.signature = EOCD_SIG;
    ne.num_entries_disk = (uint16_t)eocd.num_entries_total;
    ne.num_entries_total = (uint16_t)eocd.num_entries_total;
    ne.cd_size = cd_size;
    ne.cd_offset = cd_offset;
    fwrite(&ne, sizeof(ne), 1, t);

    fclose(t); fclose(f);
    for (int i=0; i<eocd.num_entries_total; i++) free(fnames[i]);
    free(fnames);
    free(entries);
    remove(archive);
    rename(tmppath, archive);
    return BZ_OK;
}

int bz_chpass(const char* archive, const char* oldpass, const char* newpass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    char** fnames = (char**)calloc(eocd.num_entries_total, sizeof(char*));
    for (int i = 0; i < eocd.num_entries_total; i++)
        read_filename_at_offset(f, entries[i].local_offset, &fnames[i]);

    char tmppath[MAX_PATH];
    make_temp_name(archive, tmppath, sizeof(tmppath));
    FILE* t = fopen(tmppath, "wb");
    if (!t) { free(entries); for (int i=0; i<eocd.num_entries_total; i++) free(fnames[i]); free(fnames); fclose(f); set_err("Cannot create temp"); return BZ_ERROR; }

    int new_encrypted = (newpass && *newpass) ? 1 : 0;
    size_t old_passlen = (oldpass && *oldpass) ? strlen(oldpass) : 0;
    size_t new_passlen = new_encrypted ? strlen(newpass) : 0;

    for (int i = 0; i < eocd.num_entries_total; i++) {
        fseek(f, entries[i].local_offset, SEEK_SET);
        LocalFileHeader lh;
        fread(&lh, sizeof(lh), 1, f);
        fseek(f, lh.filename_len + lh.extra_len, SEEK_CUR);

        int encrypted = (lh.flags & 1);

        uint32_t data_sz = lh.compressed_size;
        if (encrypted) data_sz += ENC_HEADER_LEN;

        uint8_t* block = (uint8_t*)malloc(data_sz);
        fread(block, 1, data_sz, f);

        if (encrypted && oldpass && *oldpass) {
            init_keys((uint8_t*)oldpass, old_passlen);
            dec_buffer(block, data_sz);
            data_sz -= ENC_HEADER_LEN;
            memmove(block, block + ENC_HEADER_LEN, data_sz);
        }

        uint32_t new_offset = ftell(t);
        uint16_t new_flags = lh.flags;
        if (new_encrypted) new_flags |= 1;
        else new_flags &= ~1;
        lh.flags = new_flags;

        fwrite(&lh, sizeof(lh), 1, t);
        if (fnames[i]) fwrite(fnames[i], 1, lh.filename_len, t);

        if (new_encrypted) {
            enc_write_header(t, lh.crc32, (uint8_t*)newpass, new_passlen);
            enc_buffer(block, data_sz);
        }
        fwrite(block, 1, data_sz, t);
        free(block);

        entries[i].local_offset = new_offset;
        entries[i].flags = new_flags;
    }

    uint32_t cd_offset = ftell(t);
    for (int i = 0; i < eocd.num_entries_total; i++) {
        fwrite(&entries[i], sizeof(CentralDirEntry), 1, t);
        if (fnames[i]) fwrite(fnames[i], 1, entries[i].filename_len, t);
    }
    uint32_t cd_size = ftell(t) - cd_offset;
    EOCD ne;
    memset(&ne, 0, sizeof(ne));
    ne.signature = EOCD_SIG;
    ne.num_entries_disk = (uint16_t)eocd.num_entries_total;
    ne.num_entries_total = (uint16_t)eocd.num_entries_total;
    ne.cd_size = cd_size;
    ne.cd_offset = cd_offset;
    fwrite(&ne, sizeof(ne), 1, t);

    fclose(t); fclose(f);
    for (int i=0; i<eocd.num_entries_total; i++) free(fnames[i]);
    free(fnames);
    free(entries);
    remove(archive);
    rename(tmppath, archive);
    return BZ_OK;
}

int bz_repair(const char* archive, const char* output) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    uint8_t* data = (uint8_t*)malloc(fsize);
    fread(data, 1, fsize, f);
    fclose(f);

    typedef struct { uint32_t offset; char* name; uint32_t comp_size; uint32_t uncomp_size; uint32_t crc; int method; int encrypted; } FoundEntry;
    FoundEntry* found = NULL;
    int fcount = 0, fcap = 0;

    for (long i = 0; i <= fsize - (long)sizeof(LocalFileHeader); i++) {
        if (*(uint32_t*)(data + i) == LOCAL_HEADER_SIG) {
            LocalFileHeader* lh = (LocalFileHeader*)(data + i);
            if ((long)(i + sizeof(LocalFileHeader) + lh->filename_len) > fsize) continue;
            if (fcount >= fcap) {
                fcap = fcap ? fcap * 2 : 64;
                found = (FoundEntry*)realloc(found, fcap * sizeof(FoundEntry));
            }
            found[fcount].offset = i;
            found[fcount].name = (char*)malloc(lh->filename_len + 1);
            memcpy(found[fcount].name, data + i + sizeof(LocalFileHeader), lh->filename_len);
            found[fcount].name[lh->filename_len] = 0;
            found[fcount].comp_size = lh->compressed_size;
            found[fcount].uncomp_size = lh->uncompressed_size;
            found[fcount].crc = lh->crc32;
            found[fcount].method = lh->compression;
            found[fcount].encrypted = lh->flags & 1;
            fcount++;
        }
    }

    if (fcount == 0) { free(data); free(found); set_err("No ZIP entries found"); return BZ_CORRUPT; }

    FILE* t = fopen(output, "wb");
    if (!t) { free(data); free(found); set_err("Cannot create %s", output); return BZ_ERROR; }

    for (int i = 0; i < fcount; i++) {
        LocalFileHeader* lh = (LocalFileHeader*)(data + found[i].offset);
        size_t hdr_sz = sizeof(LocalFileHeader) + lh->filename_len + lh->extra_len;
        uint32_t data_sz = lh->compressed_size;
        if (lh->flags & 1) data_sz += ENC_HEADER_LEN;

        found[i].offset = ftell(t);
        fwrite(data + found[i].offset, 1, hdr_sz + data_sz, t);
    }

    uint32_t cd_offset = ftell(t);
    for (int i = 0; i < fcount; i++) {
        uint16_t mod_time, mod_date;
        dos_date_time(&mod_time, &mod_date);
        CentralDirEntry ce;
        memset(&ce, 0, sizeof(ce));
        ce.signature = CENTRAL_DIR_SIG;
        ce.version_made = 20;
        ce.version_needed = 20;
        ce.flags = found[i].encrypted ? 1 : 0;
        ce.compression = (uint16_t)found[i].method;
        ce.mod_time = mod_time;
        ce.mod_date = mod_date;
        ce.crc32 = found[i].crc;
        ce.compressed_size = found[i].comp_size;
        ce.uncompressed_size = found[i].uncomp_size;
        ce.filename_len = (uint16_t)strlen(found[i].name);
        ce.local_offset = found[i].offset;
        fwrite(&ce, sizeof(ce), 1, t);
        fwrite(found[i].name, 1, ce.filename_len, t);
    }
    uint32_t cd_size = ftell(t) - cd_offset;
    EOCD eocd;
    memset(&eocd, 0, sizeof(eocd));
    eocd.signature = EOCD_SIG;
    eocd.num_entries_disk = (uint16_t)fcount;
    eocd.num_entries_total = (uint16_t)fcount;
    eocd.cd_size = cd_size;
    eocd.cd_offset = cd_offset;
    fwrite(&eocd, sizeof(eocd), 1, t);

    fclose(t);
    for (int i = 0; i < fcount; i++) free(found[i].name);
    free(found);
    free(data);
    return BZ_OK;
}

int bz_split(const char* archive, size_t part_size) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    fseek(f, 0, SEEK_SET);

    size_t actual_part = part_size;
    int num_parts = (int)((fsize + actual_part - 1) / actual_part);
    if (num_parts > 999) { fclose(f); set_err("Too many parts"); return BZ_ERROR; }

    uint8_t* buf = (uint8_t*)malloc(actual_part);
    for (int i = 0; i < num_parts; i++) {
        char pname[MAX_PATH];
        snprintf(pname, sizeof(pname), "%s.part%03d", archive, i + 1);
        FILE* p = fopen(pname, "wb");
        if (!p) { free(buf); fclose(f); set_err("Cannot create %s", pname); return BZ_ERROR; }
        size_t to_read = (i < num_parts - 1) ? actual_part : (fsize - i * actual_part);
        size_t read = fread(buf, 1, to_read, f);
        fwrite(buf, 1, read, p);
        fclose(p);
    }

    free(buf);
    fclose(f);
    return BZ_OK;
}

int bz_merge(const char* const* parts, int count, const char* output) {
    FILE* t = fopen(output, "wb");
    if (!t) { set_err("Cannot create %s", output); return BZ_ERROR; }
    uint8_t* buf = (uint8_t*)malloc(BUFFER_SIZE);
    for (int i = 0; i < count; i++) {
        FILE* p = fopen(parts[i], "rb");
        if (!p) { free(buf); fclose(t); set_err("Cannot open %s", parts[i]); return BZ_ERROR; }
        size_t n;
        while ((n = fread(buf, 1, BUFFER_SIZE, p)) > 0)
            fwrite(buf, 1, n, t);
        fclose(p);
    }
    free(buf);
    fclose(t);
    return BZ_OK;
}

int bz_encrypt(const char* archive, const char* pass) {
    return bz_chpass(archive, "", pass);
}

int bz_decrypt(const char* archive, const char* pass) {
    return bz_chpass(archive, pass, "");
}

int bz_test(const char* archive, const char* pass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    int has_pass = (pass && *pass) ? 1 : 0;
    size_t passlen = has_pass ? strlen(pass) : 0;
    int errors = 0;

    printf("Testing archive: %s\n", archive);
    printf("Total entries: %d\n", eocd.num_entries_total);

    for (int i = 0; i < eocd.num_entries_total; i++) {
        char* fname = NULL;
        read_filename_at_offset(f, entries[i].local_offset, &fname);
        printf("  Testing: %s ... ", fname ? fname : "(unknown)");

        fseek(f, entries[i].local_offset, SEEK_SET);
        LocalFileHeader lh;
        if (fread(&lh, sizeof(lh), 1, f) != 1) {
            printf("FAILED (cannot read header)\n"); errors++; free(fname); continue;
        }
        fseek(f, lh.filename_len + lh.extra_len, SEEK_CUR);

        uint32_t data_sz = lh.compressed_size;
        if (lh.flags & 1) data_sz += ENC_HEADER_LEN;
        uint8_t* comp_data = (uint8_t*)malloc(data_sz);
        if (fread(comp_data, 1, data_sz, f) != data_sz) {
            printf("FAILED (read error)\n"); free(comp_data); errors++; free(fname); continue;
        }

        if (lh.flags & 1) {
            if (!has_pass) {
                printf("SKIPPED (password required)\n"); free(comp_data); free(fname); continue;
            }
            init_keys((uint8_t*)pass, passlen);
            dec_buffer(comp_data, data_sz);
            if (comp_data[ENC_HEADER_LEN - 1] != (uint8_t)(lh.crc32 >> 24)) {
                printf("FAILED (wrong password)\n"); free(comp_data); errors++; free(fname); continue;
            }
            data_sz -= ENC_HEADER_LEN;
            memmove(comp_data, comp_data + ENC_HEADER_LEN, data_sz);
        }

        if (lh.compression == 8) {
            uint8_t* uncomp = (uint8_t*)malloc(lh.uncompressed_size);
            size_t actual = lh.uncompressed_size;
            if (decompress_data(comp_data, data_sz, uncomp, &actual) != BZ_OK) {
                printf("FAILED (decompression)\n"); free(uncomp); free(comp_data); errors++; free(fname); continue;
            }
            uint32_t crc = calc_crc32(0, uncomp, actual);
            free(uncomp);
            if (crc != lh.crc32) {
                printf("FAILED (CRC mismatch)\n"); free(comp_data); errors++; free(fname); continue;
            }
        } else {
            uint32_t crc = calc_crc32(0, comp_data, data_sz);
            if (crc != lh.crc32) {
                printf("FAILED (CRC mismatch)\n"); free(comp_data); errors++; free(fname); continue;
            }
        }
        printf("OK\n");
        free(comp_data);
        free(fname);
    }

    free(entries);
    fclose(f);
    if (errors > 0) { set_err("%d test(s) failed", errors); return BZ_ERROR; }
    printf("All tests passed.\n");
    return BZ_OK;
}

int bz_compare(const char* archive, const char* folder, const char* pass) {
    FILE* f = fopen(archive, "rb");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }
    CentralDirEntry* entries = NULL;
    if (read_central_dir(f, &eocd, &entries) != BZ_OK) { fclose(f); return BZ_ERROR; }

    int diffs = 0;

    for (int i = 0; i < eocd.num_entries_total; i++) {
        char* fname = NULL;
        read_filename_at_offset(f, entries[i].local_offset, &fname);
        if (!fname) continue;

        char diskpath[MAX_PATH];
        snprintf(diskpath, sizeof(diskpath), "%s\\%s", folder, fname);
        printf("  %s ... ", fname);

        if (!file_exists(diskpath)) {
            printf("MISSING on disk\n"); diffs++; free(fname); continue;
        }

        size_t disk_sz = get_file_size(diskpath);
        if (disk_sz != entries[i].uncompressed_size) {
            printf("SIZE MISMATCH (archive: %u, disk: %zu)\n",
                   entries[i].uncompressed_size, disk_sz);
            diffs++; free(fname); continue;
        }

        uint8_t* disk_data;
        size_t disk_data_size;
        if (read_file(diskpath, &disk_data, &disk_data_size) != BZ_OK) {
            printf("CANNOT READ\n"); diffs++; free(fname); continue;
        }
        uint32_t disk_crc = calc_crc32(0, disk_data, disk_data_size);
        free(disk_data);

        if (disk_crc != entries[i].crc32) {
            printf("CRC MISMATCH (archive: %08X, disk: %08X)\n",
                   entries[i].crc32, disk_crc);
            diffs++;
        } else {
            printf("OK\n");
        }
        free(fname);
    }

    free(entries);
    fclose(f);
    if (diffs > 0) { set_err("%d difference(s) found", diffs); return BZ_ERROR; }
    printf("All files match.\n");
    return BZ_OK;
}

int bz_clean(const char* archive, const char* const* patterns, int count) {
    return bz_delete(archive, patterns, count);
}

int bz_comment(const char* archive, const char* text) {
    FILE* f = fopen(archive, "rb+");
    if (!f) { set_err("Cannot open %s", archive); return BZ_ERROR; }
    EOCD eocd;
    if (read_eocd(f, &eocd) != BZ_OK) { fclose(f); return BZ_ERROR; }

    size_t comment_len = text ? strlen(text) : 0;
    if (comment_len > 65535) comment_len = 65535;

    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    long search_start = fsize - 65557;
    if (search_start < 0) search_start = 0;

    char* buf = (char*)malloc(fsize - search_start);
    fseek(f, search_start, SEEK_SET);
    size_t br = fread(buf, 1, fsize - search_start, f);

    long eocd_offset = -1;
    for (long i = br - 22; i >= 0; i--) {
        if (*(uint32_t*)(buf + i) == EOCD_SIG) {
            eocd_offset = search_start + i;
            break;
        }
    }
    free(buf);
    if (eocd_offset < 0) { fclose(f); set_err("EOCD not found"); return BZ_CORRUPT; }

    fseek(f, eocd_offset, SEEK_SET);
    EOCD ne;
    memcpy(&ne, &eocd, sizeof(ne));
    ne.comment_len = (uint16_t)comment_len;
    fwrite(&ne, sizeof(ne), 1, f);
    if (comment_len > 0) fwrite(text, 1, comment_len, f);

    fclose(f);
    return BZ_OK;
}

int bz_speed(const char* folder, int level) {
    char** files = NULL;
    int count = 0;
    int ret = BZ_OK;

    if (folder && *folder) {
        if (collect_files(folder, 1, &files, &count) != BZ_OK || count == 0) {
            if (count == 0) set_err("No files in folder");
            return BZ_ERROR;
        }
    } else {
        count = 1;
        files = (char**)malloc(sizeof(char*));
        files[0] = _strdup(__FILE__);
    }

    size_t total_size = 0;
    for (int i = 0; i < count; i++) {
        uint8_t* data; size_t sz;
        if (read_file(files[i], &data, &sz) == BZ_OK) {
            total_size += sz;
            free(data);
        }
    }

    if (total_size == 0) {
        for (int i = 0; i < count; i++) free(files[i]);
        free(files);
        set_err("No data to process"); return BZ_ERROR;
    }

    uint8_t* bigbuf = (uint8_t*)malloc(total_size);
    size_t offset = 0;
    for (int i = 0; i < count; i++) {
        uint8_t* data; size_t sz;
        if (read_file(files[i], &data, &sz) == BZ_OK) {
            memcpy(bigbuf + offset, data, sz);
            offset += sz;
            free(data);
        }
    }

    printf("Data size: %zu bytes\n", total_size);

    LARGE_INTEGER freq, start, end;
    QueryPerformanceFrequency(&freq);

    uint8_t* comp_buf;
    size_t comp_size;
    QueryPerformanceCounter(&start);
    if (compress_data(bigbuf, total_size, &comp_buf, &comp_size, level) != BZ_OK) {
        free(bigbuf); for (int i = 0; i < count; i++) free(files[i]); free(files);
        return BZ_ERROR;
    }
    QueryPerformanceCounter(&end);
    double comp_time = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;
    double comp_speed = total_size / comp_time / (1024 * 1024);

    printf("Compressed: %zu bytes (%.1f%%)\n", comp_size,
           total_size > 0 ? (total_size - comp_size) * 100.0 / total_size : 0);
    printf("Compression time: %.3f s (%.2f MB/s)\n", comp_time, comp_speed);

    uint8_t* decomp_buf = (uint8_t*)malloc(total_size);
    size_t decomp_size = total_size;
    QueryPerformanceCounter(&start);
    ret = decompress_data(comp_buf, comp_size, decomp_buf, &decomp_size);
    QueryPerformanceCounter(&end);
    double dec_time = (double)(end.QuadPart - start.QuadPart) / freq.QuadPart;
    double dec_speed = total_size / dec_time / (1024 * 1024);

    printf("Decompression time: %.3f s (%.2f MB/s)\n", dec_time, dec_speed);

    free(bigbuf);
    free(comp_buf);
    free(decomp_buf);
    for (int i = 0; i < count; i++) free(files[i]);
    free(files);

    if (ret != BZ_OK) { set_err("Speed test failed"); return BZ_ERROR; }
    return BZ_OK;
}

const char* bz_error(void) {
    return last_error;
}
