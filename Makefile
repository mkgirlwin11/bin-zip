CC      = gcc
CFLAGS  = -Wall -Wextra -O2

.PHONY: all clean

all: bin-zip.exe binzip.dll

binzip.dll: sources/lib.c sources/binzip.h
	$(CC) $(CFLAGS) -shared -o binzip.dll sources/lib.c -DBINZIP_EXPORTS -lz

bin-zip.exe: sources/main.c binzip.dll
	$(CC) $(CFLAGS) -o bin-zip.exe sources/main.c binzip.dll

clean:
	-del /f bin-zip.exe binzip.dll lib.o 2>nul
