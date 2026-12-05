#ifndef KERNEL_H
#define KERNEL_H

#define VGA_WIDTH 80
#define VGA_HEIGHT 20

#define PEACHOS_MAX_PATH 108

void kernel_main();
void print(const char* str);
void panic(const char* msg);
void kernel_page();
void kernel_registers();
struct user
{
    int user_auth;
    char username[10];
    char password[20];
};

struct user_database
{
    int user_count;
    struct user profile[10];
};
void load_users(struct user_database* current_users);
// useless due to no write ability in PEACH OS so I added the writeto File to do that instead, 
//run outside of PEACHOS so I could use libraries like <stdio.h>
void add_users(char* username, char* user_password, int auth_level, struct user_database* current_users);
int change_user(char*username, char* user_password, struct user_database current_users, struct user* current_user);
int get_auth_level(void); // this is so that you cannot change the auth value outside kernel.c
void super_priv(int req_auth_lvl);
#define ERROR(value) (void*)(value)
#define ERROR_I(value) (int)(value)
#define ISERR(value) ((int)value < 0)
#endif