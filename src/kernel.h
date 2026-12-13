#ifndef KERNEL_H
#define KERNEL_H

#include <stdint.h>
#define SEC_READ 1u
#define SEC_WRITE 2u
#define SEC_EXEC 4u
#define SEC_MANAGE 8u
#define SEC_ALL 15u
unsigned security_permissions(void);
unsigned security_session(void);
unsigned security_role_permissions(int role);
void security_log(const char* action, const char* target, int result);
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
    unsigned permissions;
    char username[10];
    uint8_t hashed_password[32]; // changed to uint because of hash
};

struct user_database
{
    int user_count;
    struct user profile[10];
};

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