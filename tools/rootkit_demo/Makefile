# =======================================================================
# FILE:         tools/rootkit_demo/Makefile
# DESCRIPTION:  Builds the test artifact of the rootkit collector (C-037).
#               Needs the headers of the running kernel (kernel-devel) and gcc.
#               It is NOT built or installed by any package of the project:
#               building it is a manual, deliberate step, because the result
#               taints the kernel of the host that loads it.
# AUTHOR:       Mario Luz
# VERSION:      1.0
# CREATED:      2026-08-19
# =======================================================================

obj-m += sysinspector_demo_hide.o

KDIR ?= /lib/modules/$(shell uname -r)/build
PWD  := $(shell pwd)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean
