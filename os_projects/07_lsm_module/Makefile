obj-m += mini_lsm.o
mini_lsm-objs := src/mini_lsm.o

KDIR := /lib/modules/$(shell uname -r)/build
PWD  := $(CURDIR)

all:
	$(MAKE) -C $(KDIR) M=$(PWD) modules

clean:
	$(MAKE) -C $(KDIR) M=$(PWD) clean

load:
	sudo insmod mini_lsm.ko
	dmesg | tail -20

unload:
	sudo rmmod mini_lsm

test:
	@echo "Testing LSM hooks..."
	@echo "1. Try to read /etc/shadow (should be DENIED for non-root):"
	-cat /etc/shadow 2>&1 | head -1
	@echo "2. Check dmesg for LSM messages:"
	dmesg | grep mini_lsm | tail -10
