#include "binzip.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define APP_NAME    "bin-zip"
#define APP_AUTHOR  "mkgirl"
#define APP_VERSION "0.1"

static void print_version(void) {
    printf("%s version %s by %s\n", APP_NAME, APP_VERSION, APP_AUTHOR);
}

static void print_help(void) {
    print_version();
    printf("\n");
    printf("Usage: %s <command> [keys] [arguments]\n\n", APP_NAME);
    printf("Commands:\n");
    printf("  --help         Show this help\n");
    printf("  --version      Show program version\n");
    printf("  --archives     Create archive from files/folders\n");
    printf("  --unzipping    Extract archive\n");
    printf("  --list         List files in archive\n");
    printf("  --delete       Delete files from archive\n");
    printf("  --add          Add files to existing archive\n");
    printf("  --extract      Extract single file from archive\n");
    printf("  --move         Archive and delete originals\n");
    printf("  --verify       Verify CRC32 checksums\n");
    printf("  --rename       Rename file inside archive\n");
    printf("  --password     Change archive password\n");
    printf("  --repair       Repair corrupted archive\n");
    printf("  --split        Split archive into parts\n");
    printf("  --merge        Merge archive parts\n");
    printf("  --encrypt      Encrypt archive with password\n");
    printf("  --decrypt      Decrypt archive\n");
    printf("  --test         Test archive integrity\n");
    printf("  --compare      Compare archive with folder\n");
    printf("  --clean        Remove files by mask\n");
    printf("  --comment      Add comment to archive\n");
    printf("  --speed        Benchmark compression speed\n\n");
    printf("Keys:\n");
    printf("  -i             Show info\n");
    printf("  -p<password>   Set password\n");
    printf("  -c<1..9>       Compression level (1-9)\n");
    printf("  -q             Quiet mode\n");
    printf("  -v             Verbose mode\n");
    printf("  -r             Recurse subdirectories\n");
    printf("  -o <name>      Output file name\n");
    printf("  -f             Force overwrite\n\n");
    printf("Examples:\n");
    printf("  %s --archives -c7 -p123456 -r \"C:\\My Docs\"\n", APP_NAME);
    printf("  %s --unzipping -o \"C:\\target\" \"C:\\backup.zip\"\n", APP_NAME);
    printf("  %s --list \"C:\\archive.zip\"\n", APP_NAME);
}

static int parse_number(const char* s, int* out) {
    *out = 0;
    while (*s) {
        if (!isdigit((unsigned char)*s)) return 0;
        *out = *out * 10 + (*s - '0');
        s++;
    }
    return 1;
}

static size_t parse_size(const char* s, size_t* out) {
    char buf[64];
    strncpy(buf, s, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = 0;
    char* unit = buf;
    while (*unit && isdigit((unsigned char)*unit)) unit++;
    char* num = buf;
    *unit = 0;
    unit++;
    size_t val;
    if (sscanf(num, "%zu", &val) != 1) return 0;
    if (strcmp(unit, "KB") == 0 || strcmp(unit, "kb") == 0) val *= 1024;
    else if (strcmp(unit, "MB") == 0 || strcmp(unit, "mb") == 0) val *= 1024 * 1024;
    else if (strcmp(unit, "GB") == 0 || strcmp(unit, "gb") == 0) val *= 1024 * 1024 * 1024;
    *out = val;
    return 1;
}

static int is_command(const char* arg) {
    return arg && arg[0] == '-' && arg[1] == '-';
}

static int is_key(const char* arg) {
    return arg && arg[0] == '-' && arg[1] != '-';
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        print_help();
        return 0;
    }

    const char* cmd = NULL;
    const char* password = NULL;
    int compression = 6;
    int quiet = 0;
    int verbose = 0;
    int recursive = 0;
    const char* output = NULL;
    int force = 0;
    int show_info = 0;

    int arg_idx = 1;

    if (is_command(argv[arg_idx])) {
        cmd = argv[arg_idx++];
    } else {
        print_help();
        return 1;
    }

    if (strcmp(cmd, "--help") == 0) { print_help(); return 0; }
    if (strcmp(cmd, "--version") == 0) { print_version(); return 0; }

    while (arg_idx < argc && is_key(argv[arg_idx])) {
        const char* k = argv[arg_idx];
        if (k[1] == 'i' && k[2] == 0) { show_info = 1; arg_idx++; }
        else if (k[1] == 'q' && k[2] == 0) { quiet = 1; arg_idx++; }
        else if (k[1] == 'v' && k[2] == 0) { verbose = 1; arg_idx++; }
        else if (k[1] == 'r' && k[2] == 0) { recursive = 1; arg_idx++; }
        else if (k[1] == 'f' && k[2] == 0) { force = 1; arg_idx++; }
        else if (k[1] == 'o' && k[2] == 0) {
            arg_idx++;
            if (arg_idx < argc) { output = argv[arg_idx++]; }
            else { fprintf(stderr, "Error: -o requires a value\n"); return 1; }
        }
        else if (k[1] == 'p') {
            password = k + 2;
            arg_idx++;
        }
        else if (k[1] == 'c') {
            int level;
            if (parse_number(k + 2, &level) && level >= 1 && level <= 9) {
                compression = level;
            } else {
                fprintf(stderr, "Error: -c requires level 1-9\n");
                return 1;
            }
            arg_idx++;
        }
        else {
            fprintf(stderr, "Unknown key: %s\n", k);
            return 1;
        }
    }

    int path_count = argc - arg_idx;
    const char** paths = (const char**)(argv + arg_idx);

    if (strcmp(cmd, "--archives") == 0) {
        if (show_info) {
            if (path_count < 1) {
                fprintf(stderr, "Error: --archives -i requires a path\n");
                return 1;
            }
            printf("Info mode for: %s\n", paths[0]);
            return 0;
        }
        if (path_count < 1) {
            fprintf(stderr, "Error: --archives requires at least one file/folder\n");
            return 1;
        }
        const char* archive_name = output;
        if (!archive_name) {
            const char* last = paths[path_count - 1];
            const char* base = strrchr(last, '\\');
            if (!base) base = strrchr(last, '/');
            if (!base) base = last - 1;
            base++;
            size_t len = strlen(base) + 5;
            char* aname = (char*)malloc(len);
            snprintf(aname, len, "%s.zip", base);
            archive_name = aname;
            int ret = bz_create(archive_name, paths, path_count, compression, recursive, password);
            free(aname);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        } else {
            int ret = bz_create(archive_name, paths, path_count, compression, recursive, password);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        }
        if (!quiet) printf("Archive created: %s\n", archive_name);
    }

    else if (strcmp(cmd, "--unzipping") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --unzipping requires an archive path\n");
            return 1;
        }
        const char* ext_dir = output;
        int ret = bz_extract(paths[0], ext_dir, password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Extracted: %s\n", paths[0]);
    }

    else if (strcmp(cmd, "--list") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --list requires an archive path\n");
            return 1;
        }
        if (show_info) {
            BZArchiveInfo info;
            if (bz_info(paths[0], password, &info) != BZ_OK) {
                fprintf(stderr, "Error: %s\n", bz_error()); return 1;
            }
            printf("Archive: %s\n", paths[0]);
            printf("Files: %d\n", info.file_count);
            printf("Total original: %zu bytes\n", info.total_uncomp);
            printf("Total compressed: %zu bytes\n", info.total_comp);
            printf("Encrypted: %s\n", info.encrypted ? "Yes" : "No");
            bz_free_info(&info);
        } else {
            int ret = bz_list(paths[0], password);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        }
    }

    else if (strcmp(cmd, "--delete") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --delete requires a pattern and archive\n");
            return 1;
        }
        const char* pattern = paths[0];
        const char* archive = paths[1];
        int ret = bz_delete(archive, &pattern, 1);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Deleted matching files from: %s\n", archive);
    }

    else if (strcmp(cmd, "--add") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --add requires files and archive\n");
            return 1;
        }
        const char* archive = paths[path_count - 1];
        int ret = bz_add(archive, paths, path_count - 1, compression, password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Files added to: %s\n", archive);
    }

    else if (strcmp(cmd, "--extract") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --extract requires a filename and archive\n");
            return 1;
        }
        int ret = bz_extract_file(paths[1], paths[0], password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Extracted: %s from %s\n", paths[0], paths[1]);
    }

    else if (strcmp(cmd, "--move") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --move requires at least one file and an archive\n");
            return 1;
        }
        const char* archive_name = output ? output : paths[path_count - 1];
        int ret = bz_move(archive_name, paths, output ? path_count : path_count - 1, compression, recursive, password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Moved to archive: %s\n", archive_name);
    }

    else if (strcmp(cmd, "--verify") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --verify requires an archive\n");
            return 1;
        }
        int ret = bz_verify(paths[0], password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
    }

    else if (strcmp(cmd, "--rename") == 0) {
        if (path_count < 3) {
            fprintf(stderr, "Error: --rename requires oldname newname archive\n");
            return 1;
        }
        int ret = bz_rename(paths[2], paths[0], paths[1]);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Renamed: %s -> %s\n", paths[0], paths[1]);
    }

    else if (strcmp(cmd, "--password") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --password requires an archive\n");
            return 1;
        }
        const char* oldpass = password;
        const char* newpass = NULL;
        for (int i = 0; i < argc; i++) {
            if (argv[i][0] == '-' && argv[i][1] == 'p' && argv[i] != argv[arg_idx - 1]) {
                if (!oldpass) oldpass = argv[i] + 2;
                else newpass = argv[i] + 2;
            }
        }
        if (!newpass) newpass = password;
        if (!newpass) newpass = "";
        int ret = bz_chpass(paths[0], oldpass ? oldpass : "", newpass);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Password changed for: %s\n", paths[0]);
    }

    else if (strcmp(cmd, "--repair") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --repair requires an archive\n");
            return 1;
        }
        const char* out = output;
        if (!out) {
            size_t len = strlen(paths[0]) + 8;
            char* repaired = (char*)malloc(len);
            snprintf(repaired, len, "%s.repaired", paths[0]);
            out = repaired;
            int ret = bz_repair(paths[0], out);
            free(repaired);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        } else {
            int ret = bz_repair(paths[0], out);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        }
        if (!quiet) printf("Repaired archive saved to: %s\n", out);
    }

    else if (strcmp(cmd, "--split") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --split requires size and archive/folder\n");
            return 1;
        }
        size_t part_size;
        if (!parse_size(paths[0], &part_size) || part_size < 1024) {
            fprintf(stderr, "Error: Invalid part size (use e.g. 10MB)\n");
            return 1;
        }
        int ret = bz_split(paths[1], part_size);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Split: %s into parts of %zu bytes\n", paths[1], part_size);
    }

    else if (strcmp(cmd, "--merge") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --merge requires part files\n");
            return 1;
        }
        const char* out = output;
        if (!out) {
            size_t len = strlen(paths[0]) + 16;
            char* merged = (char*)malloc(len);
            snprintf(merged, len, "%s.merged", paths[0]);
            out = merged;
            int ret = bz_merge(paths, path_count, out);
            free(merged);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        } else {
            int ret = bz_merge(paths, path_count, out);
            if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        }
        if (!quiet) printf("Merged to: %s\n", out);
    }

    else if (strcmp(cmd, "--encrypt") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --encrypt requires an archive\n");
            return 1;
        }
        if (!password || !*password) {
            fprintf(stderr, "Error: --encrypt requires -p<password>\n");
            return 1;
        }
        int ret = bz_encrypt(paths[0], password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Encrypted: %s\n", paths[0]);
    }

    else if (strcmp(cmd, "--decrypt") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --decrypt requires an archive\n");
            return 1;
        }
        if (!password || !*password) {
            fprintf(stderr, "Error: --decrypt requires -p<password>\n");
            return 1;
        }
        int ret = bz_decrypt(paths[0], password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Decrypted: %s\n", paths[0]);
    }

    else if (strcmp(cmd, "--test") == 0) {
        if (path_count < 1) {
            fprintf(stderr, "Error: --test requires an archive\n");
            return 1;
        }
        int ret = bz_test(paths[0], password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
    }

    else if (strcmp(cmd, "--compare") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --compare requires archive and folder\n");
            return 1;
        }
        int ret = bz_compare(paths[0], paths[1], password);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
    }

    else if (strcmp(cmd, "--clean") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --clean requires pattern and archive\n");
            return 1;
        }
        int ret = bz_clean(paths[1], &paths[0], 1);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Cleaned matching files from: %s\n", paths[1]);
    }

    else if (strcmp(cmd, "--comment") == 0) {
        if (path_count < 2) {
            fprintf(stderr, "Error: --comment requires text and archive\n");
            return 1;
        }
        int ret = bz_comment(paths[1], paths[0]);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
        if (!quiet) printf("Comment added to: %s\n", paths[1]);
    }

    else if (strcmp(cmd, "--speed") == 0) {
        const char* folder = (path_count > 0) ? paths[0] : NULL;
        int ret = bz_speed(folder, compression);
        if (ret != BZ_OK) { fprintf(stderr, "Error: %s\n", bz_error()); return 1; }
    }

    else {
        fprintf(stderr, "Unknown command: %s\n", cmd);
        fprintf(stderr, "Use --help for usage.\n");
        return 1;
    }

    return 0;
}
