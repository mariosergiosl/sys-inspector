/*
 * ========================================================================================
 * FILE: tools/rootkit_demo/sysinspector_demo_hide.c
 * DESCRIPTION: TEACHING kernel module that exercises layer S5 of the rootkit
 *              collector (C-037): a module that removes itself from the
 *              module list and stays loaded.
 *
 * WHY IT EXISTS:
 *   The collector src/collectors/rootkit.py crosses three sources of the same
 *   module list and reports the divergence. Four of its five layers have a
 *   user space artifact in chaos_maker. Layer S5, an ACTIVELY hidden module,
 *   has none and cannot have one: hiding a module from the kernel list needs
 *   code running INSIDE the kernel. No script can produce that divergence
 *   from outside.
 *
 *   The project rule (D-025) is that the test scenario proves what the
 *   detector was built to catch. For this layer, this file is the only way to
 *   meet the rule.
 *
 * WHAT IT DOES, AND ONLY THAT:
 *   Removes ITS OWN entry from the kernel linked list of modules, waits N
 *   seconds, and puts itself back. Nothing else.
 *
 * WHAT IT DOES NOT DO (deliberate, and what sets it apart from a real rootkit):
 *   - intercepts no syscall, changes no kernel table;
 *   - hides no process, file, port, connection or user;
 *   - grants privilege to no one, has no backdoor, no trigger, does not
 *     listen on the network;
 *   - does not persist: installs itself nowhere, does not survive a reboot;
 *   - does not hide its own object in /sys/module, ON PURPOSE: keeping that
 *     trace is exactly what makes it detectable and lets it come back.
 *
 *   It is a target, not a weapon: it reproduces ONE symptom, enough to prove
 *   the detector fires, and nothing that would make it useful for anything
 *   else.
 *
 * REVERSIBILITY:
 *   While hidden, `rmmod` does NOT find it (rmmod searches the same list it
 *   left). So it puts itself back, by a timer, after `hide_seconds`. Without
 *   that timer the module would stay loaded until reboot, which would turn a
 *   test into permanent residue on the VM.
 *
 * COST IT LEAVES (and that must be said before loading it):
 *   The kernel stays TAINTED until the next boot, with bits O (out of tree)
 *   and E (unsigned). That cannot be undone without a reboot, and it makes
 *   layer S4 of the collector flag the host for the rest of the session. On a
 *   test VM that is acceptable and even useful; on any other host, it is not.
 *
 * TECHNICAL RISK, STATED UP FRONT:
 *   The module list is changed without taking `module_mutex`, which the
 *   kernel does not export to modules. If another module is loaded or
 *   unloaded at the SAME instant, the list can be corrupted and crash the
 *   kernel. On an idle test VM the chance is remote; on a loaded host, this is
 *   not loaded. That is why chaos_maker requires its own option and never
 *   includes this artifact in --all.
 *
 * USAGE:
 *   make
 *   sudo insmod sysinspector_demo_hide.ko hide_seconds=60
 *   # the module vanishes from lsmod; /sys/module/sysinspector_demo_hide stays
 *   # ... run the capture here ...
 *   # after hide_seconds it shows up again:
 *   sudo rmmod sysinspector_demo_hide
 *
 * AUTHOR: Mario Luz (Sys-Inspector Project)
 * VERSION: 1.0
 * CREATED: 2026-08-19
 * ========================================================================================
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/timer.h>
#include <linux/jiffies.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Mario Luz (Sys-Inspector Project)");
MODULE_DESCRIPTION("Artefato de TESTE do sys-inspector: esconde a si mesmo da "
                   "lista de modulos por N segundos, para provar a deteccao. "
                   "Nao intercepta nada, nao esconde mais nada, nao persiste.");
MODULE_VERSION("1.0");

static int hide_seconds = 60;
module_param(hide_seconds, int, 0444);
MODULE_PARM_DESC(hide_seconds,
                 "Segundos escondido antes de reaparecer sozinho. Enquanto "
                 "escondido o modulo nao pode ser removido, porque rmmod o "
                 "procura na mesma lista da qual ele saiu.");

/* Previous neighbor in the list, kept to know where to return. */
static struct list_head *vizinho_anterior;
static bool escondido;
static struct timer_list temporizador;

static void esconde(void)
{
    if (escondido)
        return;
    vizinho_anterior = THIS_MODULE->list.prev;
    list_del(&THIS_MODULE->list);
    escondido = true;
    pr_info("sysinspector_demo_hide: escondido da lista de modulos por %ds. "
            "O objeto em /sys/module continua visivel de proposito.\n",
            hide_seconds);
}

static void reaparece(void)
{
    if (!escondido)
        return;
    list_add(&THIS_MODULE->list, vizinho_anterior);
    escondido = false;
    pr_info("sysinspector_demo_hide: de volta a lista de modulos. "
            "Ja pode remover com rmmod.\n");
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,15,0)
static void ao_expirar(struct timer_list *t)
#else
static void ao_expirar(unsigned long dado)
#endif
{
    reaparece();
}

static int __init demo_init(void)
{
    if (hide_seconds < 1)
        hide_seconds = 1;
    if (hide_seconds > 600)
        hide_seconds = 600;   /* ceiling: this is a test, not an installation */

    pr_warn("sysinspector_demo_hide: ARTEFATO DE TESTE carregado. O kernel fica "
            "tingido (O+E) ate o proximo boot.\n");

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4,15,0)
    timer_setup(&temporizador, ao_expirar, 0);
#else
    setup_timer(&temporizador, ao_expirar, 0);
#endif
    mod_timer(&temporizador, jiffies + msecs_to_jiffies(hide_seconds * 1000));

    esconde();
    return 0;
}

static void __exit demo_exit(void)
{
    del_timer_sync(&temporizador);
    reaparece();
    pr_info("sysinspector_demo_hide: descarregado.\n");
}

module_init(demo_init);
module_exit(demo_exit);
