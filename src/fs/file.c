#include "file.h"
#include "config.h"
#include "memory/memory.h"
#include "memory/heap/kheap.h"
#include "string/string.h"
#include "disk/disk.h"
#include "fat/fat16.h"
#include "status.h"
#include "kernel.h"
#include "task/process.h"
//#include "process.h" // to access the current process to test authorization
struct filesystem* filesystems[PEACHOS_MAX_FILESYSTEMS];
struct file_descriptor* file_descriptors[PEACHOS_MAX_FILE_DESCRIPTORS];
/* Root-directory FAT16 policy table. Unknown files are denied. */
static struct file_policy {
    const char* name;
    char owner[10];
    unsigned owner_mask;
    unsigned other_mask;
} policies[] = {
    {"hello.txt", "admin", SEC_READ, SEC_READ},
    {"regular.txt", "mwilson", SEC_READ | SEC_WRITE, 0},
    {"secret.txt", "admin", SEC_READ, 0},
    {"blank.bin", "mwilson", SEC_READ | SEC_EXEC, SEC_READ | SEC_EXEC}
};
static struct file_policy* policy_find(int drive, const char* name)
{
    if (drive != 0 || !name) return 0;
    for (unsigned i = 0; i < sizeof(policies)/sizeof(policies[0]); i++)
        if (istrncmp(name, policies[i].name, 13) == 0) return &policies[i];
    return 0;
}
static int policy_owner(struct file_policy* p)
{
    return strncmp(security_username(), p->owner, 10) == 0;
}
int file_policy_allows(int drive, const char* name, FILE_MODE mode)
{
    struct file_policy* p = policy_find(drive, name);
    unsigned need;
    if (mode == FILE_MODE_READ) need = SEC_READ;
    else if (mode == FILE_MODE_EXEC) need = SEC_READ | SEC_EXEC;
    else if (mode == FILE_MODE_WRITE || mode == FILE_MODE_APPEND) need = SEC_WRITE;
    else return 0;
    if (!p || !security_username()[0]) return 0;
    unsigned allowed = policy_owner(p) ? p->owner_mask : p->other_mask;
    return (allowed & need) == need && (security_permissions() & need) == need;
}
int file_chmod(const char* filename, unsigned owner_mask, unsigned other_mask)
{
    int res = -EACCES;
    struct path_root* root = pathparser_parse(filename, 0);
    if (root && root->first && !root->first->next &&
        !( (owner_mask | other_mask) & ~SEC_FILE_MASK)) {
        struct file_policy* p = policy_find(root->drive_no, root->first->part);
        if (p && policy_owner(p) && (security_permissions() & SEC_CHMOD)) {
            p->owner_mask = owner_mask;
            p->other_mask = other_mask;
            res = 0;
        }
    }
    if (root) pathparser_free(root);
    security_log("chmod", filename, res);
    return res;
}
int file_chown(const char* filename, const char* owner)
{
    int res = -EACCES;
    struct path_root* root = pathparser_parse(filename, 0);
    if (root && root->first && !root->first->next && owner && owner[0] && strnlen(owner, 10) < 10 && security_user_exists(owner)) {
        struct file_policy* p = policy_find(root->drive_no, root->first->part);
        if (p && policy_owner(p) && (security_permissions() & SEC_CHMOD)) {
            strncpy(p->owner, owner, sizeof(p->owner));
            res = 0;
        }
    }
    if (root) pathparser_free(root);
    security_log("chown", filename, res);
    return res;
}
static int descriptor_authorized(struct file_descriptor* desc)
{
    return file_policy_allows(desc->disk->id, desc->policy_name, desc->mode);
}
static struct filesystem** fs_get_free_filesystem()
{
    int i = 0;
    for (i = 0; i < PEACHOS_MAX_FILESYSTEMS; i++)
    {
        if (filesystems[i] == 0)
        {
            return &filesystems[i];
        }
    }

    return 0;
}

void fs_insert_filesystem(struct filesystem* filesystem)
{
    struct filesystem** fs;
    fs = fs_get_free_filesystem();
    if (!fs)
    {
        print("Problem inserting filesystem"); 
        while(1) {}
    }

    *fs = filesystem;
}

static void fs_static_load()
{
    fs_insert_filesystem(fat16_init());
}

void fs_load()
{
    memset(filesystems, 0, sizeof(filesystems));
    fs_static_load();
}

void fs_init()
{
    memset(file_descriptors, 0, sizeof(file_descriptors));
    fs_load();
}

static void file_free_descriptor(struct file_descriptor* desc)
{
    file_descriptors[desc->index-1] = 0x00;
    kfree(desc);
}

void file_close_session(unsigned session)
{
    for (int i = 0; i < PEACHOS_MAX_FILE_DESCRIPTORS; i++) {
        struct file_descriptor* d = file_descriptors[i];
        if (d && d->session == session && d->filesystem->close(d->private) == 0)
            file_free_descriptor(d);
    }
}

static int file_new_descriptor(struct file_descriptor** desc_out)
{
    int res = -ENOMEM;
    for (int i = 0; i < PEACHOS_MAX_FILE_DESCRIPTORS; i++)
    {
        if (file_descriptors[i] == 0)
        {
            struct file_descriptor* desc = kzalloc(sizeof(struct file_descriptor));
            if (!desc) return -ENOMEM;
            // Descriptors start at 1
            desc->index = i + 1;
            file_descriptors[i] = desc;
            *desc_out = desc;
            res = 0;
            break;
        }
    }

    return res;
}

static struct file_descriptor* file_get_descriptor(int fd)
{
    if (fd <= 0 || fd > PEACHOS_MAX_FILE_DESCRIPTORS)
    {
        return 0;
    }

    // Descriptors start at 1
    int index = fd - 1;
    struct file_descriptor* desc = file_descriptors[index];
    if (desc && (desc->owner != process_current() || desc->session != security_session())) return 0;
    return desc;
}

struct filesystem* fs_resolve(struct disk* disk)
{
    struct filesystem* fs = 0;
    for (int i = 0; i < PEACHOS_MAX_FILESYSTEMS; i++)
    {
        if (filesystems[i] != 0 && filesystems[i]->resolve(disk) == 0)
        {
            fs = filesystems[i];
            break;
        }
    }

    return fs;
}

FILE_MODE file_get_mode_by_string(const char* str)
{
    FILE_MODE mode = FILE_MODE_INVALID;
    if (strncmp(str, "r", 2) == 0)
    {
        mode = FILE_MODE_READ;
    }
    else if(strncmp(str, "w", 2) == 0)
    {
        mode = FILE_MODE_WRITE;
    }
    else if(strncmp(str, "a", 2) == 0)
    {
        mode = FILE_MODE_APPEND;
    }
    else if (strncmp(str, "x", 2) == 0) mode = FILE_MODE_EXEC;
    return mode;
}

int fopen(const char* filename, const char* mode_str)
{
    int res = 0;
    struct path_root* root_path = pathparser_parse(filename, NULL);
    if (!root_path)
    {
        res = -EINVARG;
        goto out;
    }

    // We cannot have just a root path 0:/ 0:/test.txt
    if (!root_path->first)
    {
        res = -EINVARG;
        goto out;
    }

    // Ensure the disk we are reading from exists
    struct disk* disk = disk_get(root_path->drive_no);
    if (!disk)
    {
        res = -EIO;
        goto out;
    }

    if (!disk->filesystem)
    {
        res = -EIO;
        goto out;
    }

    FILE_MODE mode = file_get_mode_by_string(mode_str);
    if (mode == FILE_MODE_INVALID)
    {
        res = -EINVARG;
        goto out;
    }
    //struct process* curProcess = process_current();
    //uint8_t process_auth_level = curProcess -> authLvl; //gets the authLvl from the current process
    
    void* descriptor_private_data = disk->filesystem->open(disk, root_path->first, mode);
    if (ISERR(descriptor_private_data)) // send it in the open function in fat16.c
    {
        res = ERROR_I(descriptor_private_data);
        goto out;
    }

    struct file_descriptor* desc = 0;
    res = file_new_descriptor(&desc);
    if (res < 0)
    {
        disk->filesystem->close(descriptor_private_data);
        goto out;
    }
    
    strncpy(desc->policy_name, root_path->first->part, sizeof(desc->policy_name));
    desc->mode = mode;
    desc->owner = process_current();
    desc->session = security_session();
    desc->filesystem = disk->filesystem;
    desc->private = descriptor_private_data;
    desc->disk = disk;
    res = desc->index;

out:
    if (root_path) pathparser_free(root_path);
    security_log(mode_str, filename, res);

    return res;
}

int fstat(int fd, struct file_stat* stat)
{
    int res = 0;
    struct file_descriptor* desc = file_get_descriptor(fd);
    if (!desc)
    {
        res = -EIO;
        goto out;
    }

    if (!descriptor_authorized(desc)) return -EACCES;
    res = desc->filesystem->stat(desc->disk, desc->private, stat);
out:
    return res;
}

int fclose(int fd)
{
    int res = 0;
    struct file_descriptor* desc = file_get_descriptor(fd);
    if (!desc)
    {
        res = -EIO;
        goto out;
    }

    res = desc->filesystem->close(desc->private);
    if (res == PEACHOS_ALL_OK)
    {
        file_free_descriptor(desc);
    }
out:
    return res;
}

int fseek(int fd, int offset, FILE_SEEK_MODE whence)
{
    int res = 0;
    struct file_descriptor* desc = file_get_descriptor(fd);
    if (!desc)
    {
        res = -EIO;
        goto out;
    }

    if (!descriptor_authorized(desc)) return -EACCES;
    res = desc->filesystem->seek(desc->private, offset, whence);
out:
    return res;
}
int fread(void* ptr, uint32_t size, uint32_t nmemb, int fd)
{
    int res = 0;
    if (size == 0 || nmemb == 0 || fd < 1)
    {
        res = -EINVARG;
        goto out;
    }

    struct file_descriptor* desc = file_get_descriptor(fd);
    if (!desc)
    {
        res = -EINVARG;
        goto out;
    }

    if ((desc->mode != FILE_MODE_READ && desc->mode != FILE_MODE_EXEC) || !descriptor_authorized(desc)) return -EACCES;
    res = desc->filesystem->read(desc->disk, desc->private, size, nmemb, (char*) ptr);
out:
    return res;
}