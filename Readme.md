# bin-zip

**Console archiver for Windows**

- Developer: mkgirl
- Version: 0.1
- Language: C (MinGW GCC)
- Format: ZIP

## Architecture

```
Bin-zip/
├── bin-zip.exe        CLI archiver program
├── binzip.dll         Dynamic library with ZIP engine
├── Readme.md          This file
├── sources/
│   ├── main.c         CLI entry point (argument parsing, command dispatch)
│   ├── lib.c          Library implementation (ZIP format, encryption, I/O)
│   └── binzip.h       Public API header for binzip.dll
```

## Dependencies

- **MinGW GCC** (tested with GCC 15.2.0 / x86_64-w64-mingw32)
- **zlib** (deflate/inflate compression, linked via `-lz`)
- Windows API (FindFirstFile, GetFileAttributes, etc.)

## Build

### Using make:

```
make          # build both bin-zip.exe and binzip.dll
make clean    # remove build artifacts
```

### Manual:

```
:: Build DLL
gcc -shared -o binzip.dll sources/lib.c -lz -DBINZIP_EXPORTS

:: Build EXE (link with DLL)
gcc -o bin-zip.exe sources/main.c binzip.dll
```

## Usage

```
bin-zip <command> [keys] [arguments]
```

### Commands

| Command        | Description                               |
|----------------|-------------------------------------------|
| `--help`       | Show help message                         |
| `--version`    | Show program version                      |
| `--archives`   | Create archive from files/folders         |
| `--unzipping`  | Extract archive                           |
| `--list`       | List files in archive                     |
| `--delete`     | Delete files from archive by pattern      |
| `--add`        | Add files to existing archive             |
| `--extract`    | Extract single file from archive          |
| `--move`       | Archive and delete originals              |
| `--verify`     | Verify CRC32 checksums of archive files   |
| `--rename`     | Rename file inside archive                |
| `--password`   | Change archive password                   |
| `--repair`     | Rebuild corrupted archive                 |
| `--split`      | Split archive into parts                  |
| `--merge`      | Merge archive parts                       |
| `--encrypt`    | Encrypt archive with password             |
| `--decrypt`    | Remove encryption from archive            |
| `--test`       | Test archive integrity                    |
| `--compare`    | Compare archive with folder on disk       |
| `--clean`      | Remove files by wildcard pattern          |
| `--comment`    | Add or modify archive comment             |
| `--speed`      | Benchmark compression/decompression speed |

### Keys

| Key         | Description                                |
|-------------|--------------------------------------------|
| `-i`        | Show detailed info                         |
| `-p123456`  | Set password (the number after `p`)        |
| `-c1..-c9`  | Compression level (1-9)                    |
| `-q`        | Quiet mode (no progress output)            |
| `-v`        | Verbose mode                               |
| `-r`        | Recurse subdirectories                     |
| `-o "name"` | Output file name                           |
| `-f`        | Force overwrite without asking             |

## Technical Details

### ZIP Format

The program uses the standard ZIP format with:
- **Local file headers** (signature `0x04034b50`)
- **Central directory** (signature `0x02014b50`)
- **End of central directory record** (signature `0x06054b50`)
- **Deflate compression** (method 8) via zlib
- **Store** (method 0) for incompressible data or level 0
- **PKWARE traditional encryption** (ZIP 2.0) for password protection

### Encryption

Password protection uses the ZIP 2.0 traditional PKWARE encryption algorithm:
- Three 32-bit CRC32-based keys initialized from the password
- 12-byte encryption header prepended to file data
- Last byte of header is the high byte of the file CRC32 (used for password verification)
- Stream cipher XOR encryption with key rotation per byte

### Repair

The `--repair` command scans the entire file for local file header signatures
(`0x04034b50`) and rebuilds the central directory from them. This can recover
data from archives with a damaged central directory.

### Split/Merge

`--split` divides an archive into numbered parts (`filename.part001`, etc.)
without any extra headers. `--merge` concatenates them back in order.

## Design Notes

- **binzip.dll** exports all `bz_*` functions and handles all ZIP I/O
- **bin-zip.exe** parses CLI arguments and calls the DLL functions
- Archive modifications (add, delete, rename, password change) rewrite the
  entire archive to a temp file, then replace the original
- All file paths are ANSI (Windows system codepage)
