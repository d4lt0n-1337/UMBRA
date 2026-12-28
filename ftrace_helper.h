/*
 * Helper library for ftrace hooking kernel functions
 * Author: D4LT0N (resd4lt0n@gmail.com)
 * Description: ftrace-based syscall hooking helpers for x86_64 Linux
 *              Provides fh_install_hooks / fh_remove_hooks and the
 *              trampoline/thunk used to redirect function entry.
 *              Part of the UMBRA project.
 * Target kernel: 7.2.15+kali-amd64 (x86_64)
 * License: GPL
 * */

#ifndef FTRACE_HELPER_H
#define FTRACE_HELPER_H
#include <linux/ftrace.h>
#include <linux/linkage.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/printk.h>
#include <asm/ptrace.h>

#if defined(CONFIG_X86_64) && (LINUX_VERSION_CODE >= KERNEL_VERSION(4, 17, 0))
#define PTREGS_SYSCALL_STUBS 1
#endif

/*
 * On Linux kernels 7.2.15+, kallsyms_lookup_name() is no longer exported,
 * so we have to use kprobes to get the address.
 * Full credit to @f0lg0 for the idea.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
#define KPROBE_LOOKUP 1
#include <linux/kprobes.h>
static struct kprobe kp = {
    .symbol_name = "kallsyms_lookup_name"};
#endif
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
#define FTRACE_OPS_FL_RECURSION FTRACE_OPS_FL_RECURSION_SAFE
#endif

#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 11, 0)
#define ftrace_regs pt_regs
#endif

#define HOOK(_name, _hook, _orig) \
    {                             \
        .name = (_name),          \
        .function = (_hook),      \
        .original = (_orig),      \
    }

/* We need to prevent recursive loops when hooking, otherwise the kernel will
 * panic and hang. The options are to either detect recursion by looking at
 * the function return address, or by jumping over the ftrace call. We use the
 * first option, by setting USE_FENTRY_OFFSET = 0, but could use the other by
 * setting it to 1. (Oridinarily ftrace provides it's own protections against
 * recursion, but it relies on saving return registers in $rip. We will likely
 * need the use of the $rip register in our hook, so we have to disable this
 * protection and implement our own).
 * */
#define USE_FENTRY_OFFSET 0
#if !USE_FENTRY_OFFSET
#pragma GCC optimize("-fno-optimize-sibling-calls")
#endif

/* We pack all the information we need (name, hooking function, original function)
 * into this struct. This makes it easier for setting up the hook and just passing
 * the entire struct off to fh_install_hook() later on.
 * */
struct ftrace_hook
{
    const char *name;
    void *function;
    void *original;

    unsigned long address;
    struct ftrace_ops ops;
};

/* Function Declarations */
static int fh_resolve_hook_address(struct ftrace_hook *hook);
static void notrace fh_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                                    struct ftrace_ops *ops, struct ftrace_regs *fregs);
int fh_install_hook(struct ftrace_hook *hook);
void fh_remove_hook(struct ftrace_hook *hook);
int fh_install_hooks(struct ftrace_hook *hooks, size_t count);
void fh_remove_hooks(struct ftrace_hook *hooks, size_t count);

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
/*
 * kallsyms_lookup_name() is no longer exported on kernels >= 5.7, so we
 * resolve it through a temporary kprobe.
 */
static unsigned long (*kallsyms_lookup_name_ptr)(const char *name);

static int fh_kprobe_lookup(struct kprobe *kp, const char *symbol_name)
{
    int ret;

    kp->symbol_name = symbol_name;
    ret = register_kprobe(kp);
    if (ret < 0)
        return ret;

    kallsyms_lookup_name_ptr = (unsigned long (*)(const char *))kp->addr;
    unregister_kprobe(kp);
    return 0;
}
#endif

static int fh_resolve_hook_address(struct ftrace_hook *hook)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
    if (!kallsyms_lookup_name_ptr)
        if (fh_kprobe_lookup(&kp, "kallsyms_lookup_name") < 0)
            return -EIO;
    hook->address = kallsyms_lookup_name_ptr(hook->name);
#else
    hook->address = kallsyms_lookup_name(hook->name);
#endif

    if (!hook->address) {
        pr_debug("ftrace_hook: unresolved symbol: %s\n", hook->name);
        return -ENOENT;
    }

    *((unsigned long *)hook->original) = hook->address;

    return 0;
}

static void notrace fh_ftrace_thunk(unsigned long ip, unsigned long parent_ip,
                                    struct ftrace_ops *ops, struct ftrace_regs *fregs)
{
    struct ftrace_hook *hook = container_of(ops, struct ftrace_hook, ops);
    struct pt_regs *regs;

    /* Prevent recursion: if the call already originates from this module,
     * let the original function run instead of redirecting again. */
    if (within_module(parent_ip, THIS_MODULE))
        return;

    regs = &arch_ftrace_regs(fregs)->regs;
    instruction_pointer_set(regs, (unsigned long)hook->function);
}

int fh_install_hook(struct ftrace_hook *hook)
{
    int err;

    err = fh_resolve_hook_address(hook);
    if (err)
        return err;

    hook->ops.func = fh_ftrace_thunk;
    hook->ops.flags = FTRACE_OPS_FL_SAVE_REGS |
                      FTRACE_OPS_FL_RECURSION |
                      FTRACE_OPS_FL_IPMODIFY;

    /* Add hook->address to the ftrace filter (remove == 0 means insert). */
    err = ftrace_set_filter_ip(&hook->ops, hook->address, 0, 0);
    if (err) {
        pr_debug("ftrace_hook: ftrace_set_filter_ip failed: %d\n", err);
        return err;
    }

    err = register_ftrace_function(&hook->ops);
    if (err) {
        pr_debug("ftrace_hook: register_ftrace_function failed: %d\n", err);
        return err;
    }

    return 0;
}

void fh_remove_hook(struct ftrace_hook *hook)
{
    int err;

    err = unregister_ftrace_function(&hook->ops);
    if (err)
        pr_debug("ftrace_hook: unregister_ftrace_function failed: %d\n", err);

    err = ftrace_set_filter_ip(&hook->ops, hook->address, 1, 0);
    if (err)
        pr_debug("ftrace_hook: ftrace_set_filter_ip remove failed: %d\n", err);
}

int fh_install_hooks(struct ftrace_hook *hooks, size_t count)
{
    size_t i;
    int err;

    for (i = 0; i < count; i++) {
        err = fh_install_hook(&hooks[i]);
        if (err)
            return err;
    }

    return 0;
}

void fh_remove_hooks(struct ftrace_hook *hooks, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++)
        fh_remove_hook(&hooks[i]);
}

#endif // PORT_HOOKS_H
