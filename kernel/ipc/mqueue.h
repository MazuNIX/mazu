/* SPDX-License-Identifier: MIT */
/*
 * POSIX message queue for PSE51 inter-task messaging.
 *
 * Pool-allocated, bounded queues with priority ordering and blocking.
 * Higher-priority messages are dequeued first.
 *
 * Lock ordering: mq->lock (WAITQ) -> pcpu_runq_lock (SCHED).
 */

#ifndef MAZU_MQUEUE_H
#define MAZU_MQUEUE_H

#include <mazu/base.h>
#include <mazu/list.h>
#include <mazu/spinlock.h>
#include <mazu/time.h>

#define MQ_MAX_QUEUES 8
#define MQ_MAX_MSGS 16
#define MQ_MAX_MSG_SIZE 256

/* POSIX requires _POSIX_MQ_PRIO_MAX >= 32 (priorities run [0, MQ_PRIO_MAX)).
 * Mazu picks the minimum so message storage stays compact while remaining
 * conformant; mq_send/mq_timedsend reject priorities outside this range.
 */
#define MQ_PRIO_MAX 32

struct mq_msg {
    u8 data[MQ_MAX_MSG_SIZE];
    sz len;
    u32 priority;
    struct list_head node;
    bool in_use;
};

struct proc; /* forward declaration */

struct mqueue {
    spinlock_t lock;
    struct list_head msgs;       /* sorted by priority (highest first) */
    struct list_head send_waitq; /* tasks blocked on full queue */
    struct list_head recv_waitq; /* tasks blocked on empty queue */
    struct proc *owner;
    u32 owner_gen;
    u32 generation; /* increments each open to reject stale users */
    u32 msg_count;
    u32 max_msgs;
    sz max_msg_size;
    u32 refcount; /* cap_space slots referencing this queue */
    bool in_use;
};

/* Open/create a message queue.  Returns handle >= 0 or -errno. */
i32 mqueue_open(struct proc *owner, u32 max_msgs, sz max_msg_size);

/* Check if the caller owns this handle. */
bool mqueue_check_owner(i32 handle, struct proc *caller);

/* Close and release a message queue handle. Always tears the queue down, waking
 * any blocked senders/receivers with -EBADF. The caller must hold the only
 * reference: outside tests that is sys_mq_open rolling back a queue nobody has
 * seen. Everything else goes through mqueue_put_idx, and since every queue
 * syscall pins its queue for the call, a queue is never destroyed, and its slot
 * reopened, under an operation in progress.
 */
i32 mqueue_close(i32 handle);

/* Refcount-aware release: the underlying queue is destroyed only when the last
 * cap_space slot referencing it goes away. Used by the capability layer in
 * cap_release_object().
 */
void mqueue_put_idx(i32 handle);

/* Take an active-use reference on the queue.
 *
 * Returns true on success, false if the slot is already torn down. Pairs with
 * mqueue_put_idx().
 */
bool mqueue_inc_idx(i32 handle);

/* Read the per-queue mq_msgsize.
 *
 * Returns the size in bytes, or a negative value if the handle is invalid. The
 * syscall layer uses this to enforce the POSIX "receive buffer must be >=
 * mq_msgsize" rule before calling into mqueue_receive / mqueue_timedreceive.
 */
sz mqueue_get_msgsize(i32 handle);

/* Send a message. Blocks if queue is full.
 * Returns 0 on success, -EMSGSIZE if msg too large.
 */
i32 mqueue_send(i32 handle, const void *msg, sz len, u32 priority);
i32 mqueue_trysend(i32 handle, const void *msg, sz len, u32 priority);

i32 mqueue_timedsend(i32 handle,
                     const void *msg,
                     sz len,
                     u32 priority,
                     struct time_ms timeout);

/* Receive the highest-priority message. Blocks if queue is empty.
 * Returns message length on success, or -errno.
 */
i32 mqueue_receive(i32 handle, void *buf, sz buf_size, u32 *out_priority);
i32 mqueue_tryreceive(i32 handle, void *buf, sz buf_size, u32 *out_priority);

/* Receive with timeout.  Returns message length, -ETIMEDOUT, or -errno. */
i32 mqueue_timedreceive(i32 handle,
                        void *buf,
                        sz buf_size,
                        u32 *out_priority,
                        struct time_ms timeout);

#endif /* MAZU_MQUEUE_H */
