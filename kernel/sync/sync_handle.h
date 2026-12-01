/* SPDX-License-Identifier: MIT */
/*
 * Kernel-side handle table for PSE51 synchronization objects.
 *
 * User-space identifies sync objects by integer handles (returned from
 * SYS_MUTEX_INIT, SYS_COND_INIT, SYS_SEM_INIT). The kernel maps handles to
 * pool-allocated objects.
 *
 * Pool sizes are deliberately small (bare-metal RT: bounded resources).
 */

#ifndef MAZU_SYNC_HANDLE_H
#define MAZU_SYNC_HANDLE_H

#include <mazu/base.h>
#include "barrier.h"
#include "condvar.h"
#include "mutex.h"
#include "rwlock.h"
#include "semaphore.h"

#define SYNC_MAX_MUTEXES 16
#define SYNC_MAX_CONDVARS 16
#define SYNC_MAX_SEMAPHORES 16
#define SYNC_MAX_BARRIERS 8
#define SYNC_MAX_RWLOCKS 16

/* refcount tracks how many cap_space slots reference this pool entry. The
 * underlying primitive is destroyed exactly once at the decrement that returns
 * zero: _put_idx, which the capability layer calls on cap_drop and
 * cap_revoke_delegate.
 */
struct sync_mutex_slot {
    struct pi_mutex mtx;
    u32 refcount;
    bool in_use;
};

struct sync_condvar_slot {
    struct condvar cv;
    u32 refcount;
    bool in_use;
};

struct sync_sem_slot {
    struct semaphore sem;
    u32 refcount;
    bool in_use;
};

struct sync_barrier_slot {
    struct barrier bar;
    u32 refcount;
    bool in_use;
};

struct sync_rwlock_slot {
    struct rwlock rw;
    u32 refcount;
    bool in_use;
};

/* The get functions check no ownership: the capability layer must authorize the
 * caller first. The _inc_idx helpers atomically take an active-use reference on
 * the underlying primitive.
 *
 * Returns true on success, false if the slot was already torn down. Callers
 * MUST pair every successful increment with the matching _put_idx so the
 * underlying object outlives the in-flight operation (the cap_lookup_object pin
 * contract).
 */
i32 sync_mutex_alloc(void);
struct pi_mutex *sync_mutex_get(i32 handle);
void sync_mutex_put_idx(i32 handle);
bool sync_mutex_inc_idx(i32 handle);

i32 sync_condvar_alloc(void);
struct condvar *sync_condvar_get(i32 handle);
void sync_condvar_put_idx(i32 handle);
bool sync_condvar_inc_idx(i32 handle);

i32 sync_sem_alloc(i32 initial_count);
struct semaphore *sync_sem_get(i32 handle);
void sync_sem_put_idx(i32 handle);
bool sync_sem_inc_idx(i32 handle);

i32 sync_barrier_alloc(u32 count);
struct barrier *sync_barrier_get(i32 handle);
void sync_barrier_put_idx(i32 handle);
bool sync_barrier_inc_idx(i32 handle);

i32 sync_rwlock_alloc(void);
struct rwlock *sync_rwlock_get(i32 handle);
void sync_rwlock_put_idx(i32 handle);
bool sync_rwlock_inc_idx(i32 handle);

#endif /* MAZU_SYNC_HANDLE_H */
