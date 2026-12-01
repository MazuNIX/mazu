/* SPDX-License-Identifier: MIT */
#ifndef MAZU_KERNEL_PRIO_LIST_H
#define MAZU_KERNEL_PRIO_LIST_H

#include <mazu/list.h>
#include <mazu/sched.h>

/* Insert a waiter into a list kept in descending task priority, behind every
 * waiter of equal or higher priority, so equals are served first come, first
 * served. 'type_' is the waiter struct, with members 'node' and 'task'. The
 * caller holds the lock that guards the list.
 */
#define PRIO_LIST_INSERT(head_, waiter_, type_)                  \
    do {                                                         \
        struct list_head *pos_ = (head_);                        \
        type_ *it_;                                              \
        list_for_each_entry_safe ((head_), it_, type_, node) {   \
            if (it_->task->td_prio < (waiter_)->task->td_prio) { \
                pos_ = &it_->node;                               \
                break;                                           \
            }                                                    \
        }                                                        \
        list_add_tail(pos_, &(waiter_)->node);                   \
    } while (0)

#endif /* MAZU_KERNEL_PRIO_LIST_H */
