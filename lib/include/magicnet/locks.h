#ifndef MAGICNET_LOCKS_H
#define MAGICNET_LOCKS_H
#include <stdbool.h>

int magicnet_lock_system_init(void);
void magicnet_lock_new(void *data);
void magicnet_lock_remove(void *data);
bool magicnet_lock(void *data);
bool magicnet_unlock(void *data);

#endif
