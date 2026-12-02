
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

// Save users to binary file
void save_users(struct user_database* current_database)
{
    FILE* UserFile = fopen("Users.bin", "wb");

    if (UserFile == NULL)
    {
        printf("Error opening Users.bin\n");
        return;
    }

    fwrite(current_database, sizeof(struct user_database), 1, UserFile);

    fclose(UserFile);
}

// Add a user to the database
void add_users(char* username, char* user_password,
               int auth_level, struct user_database* current_users)
{
    if (current_users->user_count >= 10)
    {
        printf("User database is full!\n");
        return;
    }

    struct user add_user = {0};

    add_user.user_auth = auth_level;

    strncpy(add_user.username, username, sizeof(add_user.username) - 1);
    strncpy(add_user.password, user_password, sizeof(add_user.password) - 1);

    int curr_user_count = current_users->user_count;

    current_users->profile[curr_user_count] = add_user;

    current_users->user_count++;
}

int main()
{
    struct user_database database = {0};

    // Administrator
    add_users("admin", "admin123", 2, &database);

    // Standard users
    add_users("jsmith", "user123", 1, &database);
    add_users("mwilson", "pass456", 1, &database);
    add_users("tgreen", "pass789", 1, &database);

    // Restricted users
    add_users("guest", "guest123", 0, &database);
    add_users("testuser", "test123", 0, &database);

    save_users(&database);

    printf("Total users saved: %d\n", database.user_count);

    return 0;
}
