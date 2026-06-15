#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <direct.h> // For _mkdir

typedef struct {
    uint32_t magic;      // 53 52 50 4B
    uint32_t reserved1;
    uint32_t table_off;  // The Magic Offset
    uint32_t reserved2;
    uint32_t str_off;    // The String Offset
    uint32_t reserved3;
    uint32_t file_count; // The Total count
    uint32_t reserved4;
} PakSiNHeader;

typedef struct {
    uint32_t offset;
    uint32_t pad1; // Padding identified from memory dump
    uint32_t size;
    uint32_t pad2;
} FileEntry;

// Robust directory creator
void make_dirs(char *path) {
    char tmp[512];
    strncpy(tmp, path, 511);
    tmp[511] = '\0';
    char *last_slash = strrchr(tmp, '/');
    if (last_slash) *last_slash = '\0';
    else return;

    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            _mkdir(tmp);
            *p = '/';
        }
    }
    _mkdir(tmp);
}

int main()
{
    FILE *f = fopen("pak0.sin", "rb");
    if (!f)
    {
        printf("Cannot open pak0.sin\n");
        return 1;
    }

    fseek(f, 0, SEEK_END);
    long total_size = ftell(f);
    rewind(f);

    unsigned char *buf = (unsigned char*)malloc(total_size);
    fread(buf, 1, total_size, f);
    fclose(f);

    PakSiNHeader *header = (PakSiNHeader*)buf;
    if (header->magic != 0x4B505253) { // 0x4B505253 is "SRPK" in Little Endian
        printf("Error: Invalid file format (Missing SRPK magic)\n");
        return 1;
    }

    int file_count = header->file_count;
    uint8_t *str_ptr = buf + header->str_off;
    FileEntry *table = (FileEntry*)(buf + header->table_off);

    printf("Starting full extraction of %d files...\n", file_count);

    for (int i = 0; i < file_count; i++)
    {
        // Skip potential newlines
        if (*str_ptr == 0x0A)
            str_ptr++;
        char *filename = (char*)str_ptr;
        size_t len = strlen(filename);

        // Ensure path looks valid
        if (len < 3 || len > 128 || strstr(filename, "/") == NULL) {
            str_ptr += (len == 0) ? 1 : len + 1;
            continue;
        }

        uint32_t start = table[i].offset;
        uint32_t fsize = table[i].size;

        if (fsize > 0 && start < (uint32_t)total_size && start + fsize <= (uint32_t)total_size)
        {
            char path[512];
            snprintf(path, sizeof(path), "extract/%s", filename);
            make_dirs(path);

            FILE *out = fopen(path, "wb");
            if (out) {
                fwrite(buf + start, 1, fsize, out);
                fclose(out);
            }
        }

        printf("\r[%d/%d] Extracting: %-40.40s", i + 1, file_count, filename);
        str_ptr += len + 1;
    }

    free(buf);
    printf("\nExtraction complete!\n");
    return 0;
}
