#ifndef BINZIP_H
#define BINZIP_H

#include <stdint.h>
#include <stddef.h>

#ifdef _WIN32
#  ifdef BINZIP_EXPORTS
#    define BINZIP_API __declspec(dllexport)
#  else
#    define BINZIP_API __declspec(dllimport)
#  endif
#else
#  define BINZIP_API
#endif

#define BZ_OK               0
#define BZ_ERROR           -1
#define BZ_WRONGPASS       -2
#define BZ_NOTFOUND        -3
#define BZ_CORRUPT         -4
#define BZ_EXISTS          -5

#define BZ_LEVEL_STORE     0
#define BZ_LEVEL_FAST      1
#define BZ_LEVEL_NORMAL    6
#define BZ_LEVEL_MAX       9

typedef struct {
    char**  filenames;
    size_t* uncomp_sizes;
    size_t* comp_sizes;
    uint32_t* crc32s;
    int     file_count;
    size_t  total_uncomp;
    size_t  total_comp;
    int     encrypted;
    char*   comment;
} BZArchiveInfo;

BINZIP_API int  bz_create(const char* archive, const char* const* files,
                          int count, int level, int recursive, const char* pass);

BINZIP_API int  bz_extract(const char* archive, const char* output,
                           const char* pass);

BINZIP_API int  bz_list(const char* archive, const char* pass);

BINZIP_API int  bz_info(const char* archive, const char* pass,
                        BZArchiveInfo* info);

BINZIP_API void bz_free_info(BZArchiveInfo* info);

BINZIP_API int  bz_add(const char* archive, const char* const* files,
                       int count, int level, const char* pass);

BINZIP_API int  bz_delete(const char* archive, const char* const* patterns,
                          int count);

BINZIP_API int  bz_extract_file(const char* archive, const char* file,
                                const char* pass);

BINZIP_API int  bz_move(const char* archive, const char* const* files,
                        int count, int level, int recursive, const char* pass);

BINZIP_API int  bz_verify(const char* archive, const char* pass);

BINZIP_API int  bz_rename(const char* archive, const char* oldname,
                          const char* newname);

BINZIP_API int  bz_chpass(const char* archive, const char* oldpass,
                          const char* newpass);

BINZIP_API int  bz_repair(const char* archive, const char* output);

BINZIP_API int  bz_split(const char* archive, size_t part_size);

BINZIP_API int  bz_merge(const char* const* parts, int count,
                         const char* output);

BINZIP_API int  bz_encrypt(const char* archive, const char* pass);

BINZIP_API int  bz_decrypt(const char* archive, const char* pass);

BINZIP_API int  bz_test(const char* archive, const char* pass);

BINZIP_API int  bz_compare(const char* archive, const char* folder,
                           const char* pass);

BINZIP_API int  bz_clean(const char* archive, const char* const* patterns,
                         int count);

BINZIP_API int  bz_comment(const char* archive, const char* text);

BINZIP_API int  bz_speed(const char* folder, int level);

BINZIP_API const char* bz_error(void);

#endif
