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
uint16_t* video_mem = 0;
uint16_t terminal_row = 0;
uint16_t terminal_col = 0;

static int usr_auth_level = 2;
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

void load_users(struct user_database* current_database)
{
    int UserFile = fopen("0:/Users.txt", "r", 2);
    if (UserFile != 0)
    {
        fread(current_database, sizeof(struct user_database), 1, UserFile);
        fclose(UserFile);
    }
}
// pretty useless becuase I cannot write to file in PeachOS, have to do outside of it. 

void add_users(char* username, char* user_password, int auth_level, struct user_database* current_users)
{
    if (current_users->user_count >= 10)
    {
        return;
    }

    struct user add_user = {0};
    if (usr_auth_level < auth_level)
    {
        add_user.user_auth = usr_auth_level;
    }
    else {
        add_user.user_auth = auth_level;
    }
    

    strncpy(add_user.username, username, sizeof(add_user.username) - 1);
    strncpy(add_user.password, user_password, sizeof(add_user.password) - 1);

    int curr_user_count = current_users->user_count;

    current_users->profile[curr_user_count] = add_user;

    current_users->user_count++;
}

int change_user(char*username, char* user_password, struct user_database current_users, struct user* tmp_user)
{
    for (int i = 0; i < current_users.user_count; i++)
    {
        if (strncmp(username, current_users.profile[i].username, 10) == 0 && strncmp(user_password, current_users.profile[i].password, 20) == 0)
        {
            *tmp_user = current_users.profile[i];

            usr_auth_level = tmp_user->user_auth;

            return 1;
        }
    }
    return 0;
}
struct user current_user = {0};

int get_auth_level(void)
{
    return usr_auth_level;
}

void super_priv(int req_auth_lvl)
{
    int temp_auth_lvl = current_user.user_auth;
    struct process* curr_process = process_current();
    if (req_auth_lvl > temp_auth_lvl)
    {
       curr_process->authLvl = 0;
    }
    else 
    {
        curr_process->authLvl = req_auth_lvl;
    }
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

    // Print password
    terminal_writechar('P', 0x0F);
    terminal_writechar('a', 0x0F);
    terminal_writechar('s', 0x0F);
    terminal_writechar('s', 0x0F);
    terminal_writechar('w', 0x0F);
    terminal_writechar('o', 0x0F);
    terminal_writechar('r', 0x0F);
    terminal_writechar('d', 0x0F);
    terminal_writechar(':', 0x0F);
    terminal_writechar(' ', 0x0F);

    for (int i = 0; print_user.password[i]; i++)
    {
        terminal_writechar(print_user.password[i], 0x0F);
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
    kernel_chunk = paging_new_4gb(PAGING_IS_WRITEABLE | PAGING_IS_PRESENT | PAGING_ACCESS_FROM_ALL);
    
    // Switch to kernel paging chunk
    paging_switch(kernel_chunk);

    // Enable paging
    enable_paging();

    // Register the kernel commands
    isr80h_register_commands();
    
    // Initialize all the system keyboards

    struct user_database current_database = {0};
    load_users(&current_database); // loads all current users into user_database


    keyboard_init();
    // COMMENTED OUT SO I COULD USE TERMINAL WRITECHAR
    //struct process* process = 0;
    //int res = process_load("0:/blank.bin", &process);
    //if (res != PEACHOS_ALL_OK)
    //{
    //    panic("Failed to load blank.bin\n");
    //}

    //task_run_first_ever_task();
    usr_auth_level = 2;




    /*
    usr_auth_level = 0; // set userId to open access. 
    void print_output_process(int varOut, char charname) {
        if (varOut != 0) {
            terminal_writechar(charname, 0x0F);
            terminal_writechar(' ', 0x0F);
            terminal_writechar('D', 0x0F);
            terminal_writechar('E', 0x0F);
            terminal_writechar('N', 0x0F);
            terminal_writechar('I', 0x0F);
            terminal_writechar('E', 0x0F);
            terminal_writechar('D', 0x0F);
            terminal_writechar('|', 0x8F);
        }
        else {
            terminal_writechar(charname, 0x0F);
            terminal_writechar(' ', 0x0F);
            terminal_writechar('A', 0x0F);
            terminal_writechar('L', 0x0F);
            terminal_writechar('L', 0x0F);
            terminal_writechar('O', 0x0F);
            terminal_writechar('W', 0x0F);
            terminal_writechar('E', 0x0F);
            terminal_writechar('D', 0x0F);
            terminal_writechar('|', 0x8F);
        }
        terminal_writechar('\n', 0x0F);
    }
    void print_output_open(int varOut, char charname) {
        if (varOut == 0) {
            terminal_writechar(charname, 0x0F);
            terminal_writechar(' ', 0x0F);
            terminal_writechar('D', 0x0F);
            terminal_writechar('E', 0x0F);
            terminal_writechar('N', 0x0F);
            terminal_writechar('I', 0x0F);
            terminal_writechar('E', 0x0F);
            terminal_writechar('D', 0x0F);
            terminal_writechar('|', 0x8F);
        }
        else {
            terminal_writechar(charname, 0x0F);
            terminal_writechar(' ', 0x0F);
            terminal_writechar('A', 0x0F);
            terminal_writechar('L', 0x0F);
            terminal_writechar('L', 0x0F);
            terminal_writechar('O', 0x0F);
            terminal_writechar('W', 0x0F);
            terminal_writechar('E', 0x0F);
            terminal_writechar('D', 0x0F);
            terminal_writechar('|', 0x8F);
        }
        terminal_writechar('\n', 0x0F);
    }

    struct process* test_process = 0;

    int a = process_load("0:/blank.bin", &test_process);
    int x = fopen("0:/secret.txt", "r", usr_auth_level);
    int y = fopen("0:/regular.txt", "r", usr_auth_level);
    int z = fopen("0:/hello.txt", "r", usr_auth_level);
    terminal_writechar('\n', 0x0F);
    terminal_writechar('0', 0x0F);
    terminal_writechar('\n', 0x0F);
    print_output_process(a, 'a');
    print_output_open(x, 'x');
    print_output_open(y, 'y');
    print_output_open(z, 'z');
    
    usr_auth_level = 1;
    a = process_load("0:/blank.bin", &test_process);
    x = fopen("0:/secret.txt", "r", usr_auth_level);
    y = fopen("0:/regular.txt", "r", usr_auth_level);
    z = fopen("0:/hello.txt", "r", usr_auth_level);
    terminal_writechar('\n', 0x0F);
    terminal_writechar('1', 0x0F);
    terminal_writechar('\n', 0x0F);
    print_output_process(a, 'a');
    print_output_open(x, 'x');
    print_output_open(y, 'y');
    print_output_open(z, 'z');

    usr_auth_level = 2;
    a = process_load("0:/blank.bin", &test_process);
    x = fopen("0:/secret.txt", "r", usr_auth_level);
    y = fopen("0:/regular.txt", "r", usr_auth_level);
    z = fopen("0:/hello.txt", "r", usr_auth_level);
    terminal_writechar('\n', 0x0F);
    terminal_writechar('2', 0x0F);
    terminal_writechar('\n', 0x0F);
    print_output_process(a, 'a');
    print_output_open(x, 'x');
    print_output_open(y, 'y');
    print_output_open(z, 'z');
    

    while(1) {}
    */
    // Administrator
    usr_auth_level = 2;
    add_users("admin", "admin123", 2, &current_database);

    // Standard users
    
    add_users("mwilson", "pass456", 1, &current_database);
    

    // Restricted users
    add_users("guest", "guest123", 0, &current_database);
    add_users("testuser", "test123", 0, &current_database);
    usr_auth_level = 1;
    change_user("mwilson", "pass456", current_database, &current_user);
    //struct user current_user = current_user;
    int user_count = current_database.user_count;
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
    

    terminal_writechar('\n', 0x0F);
    // Print username
    terminal_print_users(current_user);

    add_users("tgreen", "pass789", 2, &current_database);

    terminal_print_string("Add user: add_users(\"tgreen\", \"pass789\", 2, &current_database);");

    change_user("tgreen", "pass789", current_database, &current_user);
    terminal_print_users(current_user);


    change_user("admin", "admin123", current_database, &current_user);

    terminal_print_string("Change User admin with auth 2");

    terminal_print_users(current_user);


    add_users("jsmith", "user123", 2, &current_database);

    terminal_print_string("Add user: add_users(\"jsmith\", \"user123\", 2, &current_database);");

    terminal_print_string("Change User jsmith created during admin");

    change_user("jsmith", "user123", current_database, &current_user);

    terminal_print_users(current_user);
    terminal_writechar('\n', 0x0F);

}