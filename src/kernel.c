#include "kernel.h"
#include <stddef.h>
#include <stdint.h>
#include "idt/idt.h"
#include "memory/heap/kheap.h"
#include "memory/paging/paging.h"
#include "memory/memory.h"
#include "keyboard/keyboard.h"
#include "string/string.h"
#include "isr80h/isr80h.h"
#include "task/task.h"
#include "task/process.h"
#include "fs/file.h"
#include "disk/disk.h"
#include "fs/pparser.h"
#include "disk/streamer.h"
#include "task/tss.h"
#include "gdt/gdt.h"
#include "config.h"
#include "status.h"
#include "string/string.h"
#include "hash/sha256.h"
uint16_t* video_mem = 0;
uint16_t terminal_row = 0;
uint16_t terminal_col = 0;

static int usr_auth_level = 2;
static int fail_count = 0;
static unsigned login_failures[10]; // int to count the number of failed tried for the change user
uint16_t terminal_make_char(char c, char colour)
{
    return (colour << 8) | c;
}

void terminal_putchar(int x, int y, char c, char colour)
{
    video_mem[(y * VGA_WIDTH) + x] = terminal_make_char(c, colour);
}

void terminal_writechar(char c, char colour)
{
    if (terminal_row >= VGA_HEIGHT) {
        for (int i = 0; i < (VGA_HEIGHT-1)*VGA_WIDTH; i++) video_mem[i] = video_mem[i+VGA_WIDTH];
        for (int i = (VGA_HEIGHT-1)*VGA_WIDTH; i < VGA_HEIGHT*VGA_WIDTH; i++) video_mem[i] = 0x0720;
        terminal_row = VGA_HEIGHT-1;
    }
    if (c == '\n')
    {
        terminal_row += 1;
        terminal_col = 0;
        return;
    }

    terminal_putchar(terminal_col, terminal_row, c, colour);
    terminal_col += 1;
    if (terminal_col >= VGA_WIDTH)
    {
        terminal_col = 0;
        terminal_row += 1;
    }
}
void terminal_initialize()
{
    video_mem = (uint16_t*)(0xB8000);
    terminal_row = 0;
    terminal_col = 0;
    for (int y = 0; y < VGA_HEIGHT; y++)
    {
        for (int x = 0; x < VGA_WIDTH; x++)
        {
            terminal_putchar(x, y, ' ', 0);
        }
    }   
}



void print(const char* str)
{
    size_t len = strlen(str);
    for (int i = 0; i < len; i++)
    {
        terminal_writechar(str[i], 15);
    }
}


static struct paging_4gb_chunk* kernel_chunk = 0;

void panic(const char* msg)
{
    print(msg);
    while(1) {}
}

void kernel_page()
{
    kernel_registers();
    paging_switch(kernel_chunk);
}

struct tss tss;
struct gdt gdt_real[PEACHOS_TOTAL_GDT_SEGMENTS];
struct gdt_structured gdt_structured[PEACHOS_TOTAL_GDT_SEGMENTS] = {
    {.base = 0x00, .limit = 0x00, .type = 0x00},                // NULL Segment
    {.base = 0x00, .limit = 0xffffffff, .type = 0x9a},           // Kernel code segment
    {.base = 0x00, .limit = 0xffffffff, .type = 0x92},            // Kernel data segment
    {.base = 0x00, .limit = 0xffffffff, .type = 0xf8},              // User code segment
    {.base = 0x00, .limit = 0xffffffff, .type = 0xf2},             // User data segment
    {.base = (uint32_t)&tss, .limit=sizeof(tss), .type = 0xE9}      // TSS Segment
};

static struct user current_user;
static char known_users[10][10];
int security_user_exists(const char* name)
{
    for (int i = 0; i < 10; i++) if (known_users[i][0] && strncmp(name, known_users[i], 10) == 0) return 1;
    return 0;
}
static unsigned session_id = 1;
unsigned security_session(void) { return session_id; }
struct process_credentials {
    struct process* process;
    int role;
    unsigned permissions;
    unsigned ceiling;
    char username[10];
};
static struct process_credentials credentials[PEACHOS_MAX_PROCESSES];
static struct process_credentials* credentials_for(struct process* p)
{
    if (!p) return 0;
    for (int i = 0; i < PEACHOS_MAX_PROCESSES; i++)
        if (credentials[i].process == p) return &credentials[i];
    return 0;
}
unsigned security_role_permissions(int role)
{
    if (role == 0) return SEC_READ | SEC_DROP;
    if (role == 1) return SEC_FILE_MASK | SEC_CHMOD | SEC_DROP;
    if (role == 2) return SEC_ALL;
    return 0;
}
int get_auth_level(void)
{
    struct process* p = process_current();
    struct process_credentials* c = credentials_for(p);
    return p ? (c ? c->role : -1) : usr_auth_level;
}
unsigned security_permissions(void)
{
    struct process* p = process_current();
    struct process_credentials* c = credentials_for(p);
    return p ? (c ? c->permissions & c->ceiling & security_role_permissions(c->role) : 0)
             : current_user.permissions & security_role_permissions(usr_auth_level);
}
const char* security_username(void)
{
    struct process* p = process_current();
    struct process_credentials* c = credentials_for(p);
    return p ? (c ? c->username : "") : current_user.username;
}
int security_process_init(struct process* p)
{
    if (!p || credentials_for(p)) return -EACCES;
    for (int i = 0; i < PEACHOS_MAX_PROCESSES; i++) {
        if (credentials[i].process) continue;
        credentials[i].role = get_auth_level();
        credentials[i].permissions = security_permissions() & (SEC_FILE_MASK | SEC_DROP);
        credentials[i].ceiling = credentials[i].permissions;
        strncpy(credentials[i].username, security_username(), 10);
        credentials[i].process = p;
        return 0;
    }
    return -ENOMEM;
}
void security_process_forget(struct process* p)
{
    struct process_credentials* c = credentials_for(p);
    if (c) memset(c, 0, sizeof(*c));
}
int security_drop_permissions(unsigned mask)
{
    struct process_credentials* c = credentials_for(process_current());
    if (!(security_permissions() & SEC_DROP) || (mask & ~SEC_ALL)) return -EACCES;
    if (c) c->permissions &= ~mask;
    else if (!process_current()) current_user.permissions &= ~mask;
    else return -EACCES;
    return 0;
}
void security_log(const char* action, const char* target, int result)
{
    print("[SEC] "); print(action); print(" "); print(target);
    if (result == -EACCES) print(": Permission denied\n");
    else if (result == -ERDONLY) print(": Read-only filesystem\n");
    else if (result < 0) print(": Failed\n");
    else print(": Allowed\n");
}
void add_users(char* username, char* password, int role, struct user_database* db)
{
    if (!(security_permissions() & SEC_MANAGE) || role < 0 || role > get_auth_level() ||
        db->user_count >= 10 || strlen(username) >= 10 || strlen(password) >= 32) {
        security_log("create", username, -EACCES); return;
    } // hashing can handle up to 55 bytes but have 32 just to be safe
    for (int i = 0; i < db->user_count; i++)
        if (strncmp(username, db->profile[i].username, 10) == 0) return;
    struct user* u = &db->profile[db->user_count++];
    memset(u, 0, sizeof(*u));
    u->user_auth = role;
    u->permissions = security_role_permissions(role) & security_permissions();
    strncpy(u->username, username, 9);
    strncpy(known_users[db->user_count - 1], username, 10);
    sha256((const uint8_t*)password, strlen(password), u->hashed_password);
    //strncpy(u->password, password, 31);
    security_log("create", username, 0);
}
int change_user(char* username, char* password, struct user_database db, struct user* out)
{
    if (process_current() || !username || !password || !out || db.user_count < 0 || db.user_count > 10) return 0;
    for (int i = 0; i < db.user_count; i++) {
        if (strncmp(username, db.profile[i].username, 10) != 0) continue;
        if (login_failures[i] < 3 && strnlen(password, 32) < 32) {
            uint8_t hash[32];
            sha256((const uint8_t*)password, strlen(password), hash);
            unsigned diff = 0;
            for (int j = 0; j < 32; j++) diff |= hash[j] ^ db.profile[i].hashed_password[j];
            if (!diff) {
                file_close_session(session_id);
                current_user = db.profile[i]; *out = current_user;
                usr_auth_level = current_user.user_auth; session_id++;
                login_failures[i] = 0; fail_count = 0;
                security_log("login", username, 0); return 1;
            }
        }
        if (login_failures[i] < 3) login_failures[i]++;
        fail_count = login_failures[i];
        break;
    }
    security_log("login", username, -EACCES); return 0;
}

void super_priv(int role)
{
    struct process_credentials* c = credentials_for(process_current());
    if (!c || !(security_permissions() & SEC_DROP) || role < 0 || role > c->role) {
        security_log("privilege", "process", -EACCES); return;
    }
    c->role = role;
    c->permissions &= security_role_permissions(role);
    security_log("privilege", "process", 0);
}
static void test_open(const char* path, const char* mode)
{
    int fd = fopen(path, mode);
    if (fd > 0) fclose(fd);
}

void terminal_print_users(struct user print_user)
{
    terminal_writechar('U', 0x0F);
    terminal_writechar('s', 0x0F);
    terminal_writechar('e', 0x0F);
    terminal_writechar('r', 0x0F);
    terminal_writechar('n', 0x0F);
    terminal_writechar('a', 0x0F);
    terminal_writechar('m', 0x0F);
    terminal_writechar('e', 0x0F);
    terminal_writechar(':', 0x0F);
    terminal_writechar(' ', 0x0F);

    for (int i = 0; print_user.username[i]; i++)
    {
        terminal_writechar(print_user.username[i], 0x0F);
    }

    terminal_writechar('\n', 0x0F);

    // Print authorization
    terminal_writechar('A', 0x0F);
    terminal_writechar('u', 0x0F);
    terminal_writechar('t', 0x0F);
    terminal_writechar('h', 0x0F);
    terminal_writechar('o', 0x0F);
    terminal_writechar('r', 0x0F);
    terminal_writechar('i', 0x0F);
    terminal_writechar('z', 0x0F);
    terminal_writechar('a', 0x0F);
    terminal_writechar('t', 0x0F);
    terminal_writechar('i', 0x0F);
    terminal_writechar('o', 0x0F);
    terminal_writechar('n', 0x0F);
    terminal_writechar(':', 0x0F);
    terminal_writechar(' ', 0x0F);

    terminal_writechar(print_user.user_auth + '0', 0x0F);

    terminal_writechar('\n', 0x0F);
}

void terminal_print_string(char* string)
{
    for (int i = 0; string[i] != '\0'; i++)
    {
        terminal_writechar(string[i], 0x0F);
    }

    terminal_writechar('\n', 0x0F);
}

void kernel_main()
{
    usr_auth_level = 2; // make basic id to admin for loadup will change after initialization
    terminal_initialize();
    memset(gdt_real, 0x00, sizeof(gdt_real));
    gdt_structured_to_gdt(gdt_real, gdt_structured, PEACHOS_TOTAL_GDT_SEGMENTS);

    // Load the gdt
    gdt_load(gdt_real, sizeof(gdt_real));

    // Initialize the heap
    kheap_init();

    // Initialize filesystems
    fs_init();

    // Search and initialize the disks
    disk_search_and_init();

    // Initialize the interrupt descriptor table
    idt_init();

    // Setup the TSS
    memset(&tss, 0x00, sizeof(tss));
    tss.esp0 = 0x600000;
    tss.ss0 = KERNEL_DATA_SELECTOR;

    // Load the TSS
    tss_load(0x28);

    // Setup paging
    kernel_chunk = paging_new_4gb(PAGING_IS_WRITEABLE | PAGING_IS_PRESENT);
    
    // Switch to kernel paging chunk
    paging_switch(kernel_chunk);

    // Enable paging
    enable_paging();

    // Register the kernel commands
    isr80h_register_commands();
    
    // Initialize all the system keyboards
    fail_count = 0;
    keyboard_init();
    struct user_database db = {0};
    current_user.permissions = SEC_ALL;
    int demo = 1;
    // basically just ability to change witch demo to use


    if (demo == 1)
    {
        usr_auth_level = 2;
    add_users("admin", "admin123", 2, &db);

    // Standard users
    
    add_users("mwilson", "pass456", 1, &db);
    

    // Restricted users
    add_users("guest", "guest123", 0, &db);
    add_users("testuser", "test123", 0, &db);
    change_user("mwilson", "pass456", db, &current_user);
    // File ownership and runtime permission tests.
    int policy_fd = fopen("0:/regular.txt", "r");
    file_chmod("0:/regular.txt", SEC_WRITE, 0);
    if (policy_fd > 0) {
        struct file_stat policy_stat;
        security_log("revoked descriptor", "regular.txt", fstat(policy_fd, &policy_stat));
        fclose(policy_fd);
    }
    file_chmod("0:/regular.txt", SEC_READ | SEC_WRITE, 0);
    change_user("admin", "admin123", db, &current_user);
    test_open("0:/regular.txt", "r");
    file_chmod("0:/regular.txt", SEC_READ, SEC_READ);
    change_user("mwilson", "pass456", db, &current_user);
    //struct user current_user = current_user;
    int user_count = db.user_count;
    terminal_writechar('U', 0x0F);
    terminal_writechar('s', 0x0F);
    terminal_writechar('e', 0x0F);
    terminal_writechar('r', 0x0F);
    terminal_writechar(' ', 0x0F);
    terminal_writechar('C', 0x0F);
    terminal_writechar('o', 0x0F);
    terminal_writechar('u', 0x0F);
    terminal_writechar('n', 0x0F);
    terminal_writechar('t', 0x0F);
    terminal_writechar(':', 0x0F);
    terminal_writechar(' ', 0x0F);
    terminal_writechar(user_count + '0', 0x0F);
    terminal_writechar('\n', 0x0F);
    
    // this is for the security logging and fail count stuff
    terminal_print_string("Fail_count: ");
    terminal_writechar(fail_count + '0', 0x0F);
    terminal_writechar('\n', 0x0F);

    terminal_writechar('\n', 0x0F);
    // Print username
    terminal_print_users(current_user);

    add_users("tgreen", "pass789", 2, &db);

    terminal_print_string("Add user: add_users(\"tgreen\", \"pass789\", 2, &db);");

    change_user("tgreen", "pass789", db, &current_user);
    terminal_print_users(current_user);


    change_user("admin", "admin123", db, &current_user);

    terminal_print_string("Change User admin with auth 2");

    terminal_print_users(current_user);


    add_users("jsmith", "user123", 2, &db);

    terminal_print_string("Add user: add_users(\"jsmith\", \"user123\", 2, &db);");

    terminal_print_string("Change User jsmith created during admin");

    change_user("jsmith", "user123", db, &current_user);

    terminal_print_users(current_user);
    terminal_writechar('\n', 0x0F);
    terminal_print_string("change user: change_user(\"jsmith\", \"aaaaa\", 2, &db); 3 times");
    change_user("jsmith", "aaaaaa", db, &current_user);
    terminal_print_string("Fail_count: ");
    terminal_writechar(fail_count + '0', 0x0F);
    terminal_writechar('\n', 0x0F);
    change_user("jsmith", "aaaaaa", db, &current_user);
    terminal_print_string("Fail_count: ");
    terminal_writechar(fail_count + '0', 0x0F);
    terminal_writechar('\n', 0x0F);
    change_user("jsmith", "aaaaaa", db, &current_user);
    terminal_print_string("Fail_count: ");
    terminal_writechar(fail_count + '0', 0x0F);
    terminal_writechar('\n', 0x0F);
    terminal_print_string("change user: change_user(\"jsmith\", \"user123\", 2, &db);");
    change_user("jsmith", "user123", db, &current_user);


    }
    else
    {
    add_users("admin", "admin123", 2, &db);
    add_users("mwilson", "pass456", 1, &db);
    add_users("guest", "guest123", 0, &db);
    // Individual account restriction: standard user does not need write access.
    db.profile[1].permissions &= ~SEC_WRITE;
    change_user("guest", "guest123", db, &current_user);
    test_open("0:/hello.txt", "r");
    test_open("0:/secret.txt", "r");
    test_open("0:/blank.bin", "x");
    add_users("badadmin", "test", 2, &db);
    change_user("mwilson", "wrong", db, &current_user);
    change_user("mwilson", "pass456", db, &current_user);
    test_open("0:/regular.txt", "r");
    test_open("0:/regular.txt", "w");
    test_open("0:/blank.bin", "x");
    change_user("admin", "admin123", db, &current_user);
    test_open("0:/secret.txt", "r");
    test_open("0:/regular.txt", "w");
    struct process* demo = 0;
    int result = process_load("0:/blank.bin", &demo);
    security_log("load", "blank.bin", result);
    if (result == 0) {
        int exec_fd = fopen("0:/blank.bin", "x");
        super_priv(0);
        if (exec_fd > 0) {
            struct file_stat revoked_stat;
            security_log("privilege revoked descriptor", "blank.bin", fstat(exec_fd, &revoked_stat));
            fclose(exec_fd);
        }
        super_priv(2);
        test_open("0:/secret.txt", "r");
        test_open("0:/hello.txt", "r");
    }
    }
    if (!process_current()) {
        change_user("admin", "admin123", db, &current_user);
        struct process* test = 0;
        int result = process_load("0:/blank.bin", &test);
        security_log("load", "blank.bin", result);
        if (result == 0) {
            int fd = fopen("0:/blank.bin", "x");
            security_drop_permissions(SEC_EXEC);
            if (fd > 0) {
                struct file_stat st;
                security_log("privilege revoked descriptor", "blank.bin", fstat(fd, &st));
                fclose(fd);
            }
            super_priv(0);
            super_priv(2);
        }
    }
    
    while (1) {}
}
