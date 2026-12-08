.PHONY: default
default: allocsld.so allocsld.os

.PHONY: all
all: default

include ../config.mk

vpath %.c $(DONALD)/src
vpath %.S $(DONALD)/src

vpath %.c ../src

CFLAGS += -std=gnu99 -g -fPIC
CFLAGS += -fno-stack-protector
CFLAGS += -I$(DONALD)/src # for donald.h, for non-vpath'd .c files
CFLAGS += -I$(LIBRUNT)/include
CFLAGS += -I$(LIBSYSTRAP)/include
CFLAGS += -I$(LIBMALLOCHOOKS)/include
CFLAGS += -I../tools  # for stubgen.h
CFLAGS += -I../include  # for generic_malloc_index.h
CFLAGS += $(LIBALLOCSTOOL_CFLAGS)  # for allocmeta-defs.h
CFLAGS += -DDONALD_NAME=\"allocsld\"
CFLAGS += -DCHAIN_LOADER

# attempt to encourage binding early... this doesn't work yet
# because it only applies to defined symbols. We want to make
# undefines protected, so that the linker can bind them early,
# in our relocatable link step.
CFLAGS += -fvisibility=protected

# for debugging build problems
# CFLAGS += -save-temps
# for debugging link problems
LDFLAGS += -fno-lto -Wl,-Map=$@.map

## HACK: we use a thread-local buffer in some places, but that doesn't work
## in donald which lacks a TLS implementation
#meta-dso.o: CFLAGS += -DNO_TLS
#OBJCOPY ?= objcopy
## and another HACK: we prefix  find_and_open_meta_libfile() to avoid conflict
#meta-dso.o: meta-dso.c
#	obj=$$(mktemp); $(CC) $(CPPFLAGS) $(CFLAGS) -c -o "$$obj" "$<" && \
#$(OBJCOPY) --redefine-sym find_and_open_meta_libfile=allocsld_find_and_open_meta_libfile "$$obj" "$@"; status=$$?; rm -f "$$obj"; test $$status -eq 0 || (rm -f "$@"; false)

# Thanks to Dan Williams for the recipes that my link commands were based on.
# http://www.cs.virginia.edu/~dww4s/articles/ld_linux.html

LIBC_ARCHIVE ?= $(LIBSYSTRAP)/contrib/musl/build-$(shell uname -m)/lib/libc.a
THIS_MAKEFILE := $(lastword $(MAKEFILE_LIST))

OBJS := start.o premain.o main.o entry.o load.o chain.o debug.o allocinstr.o
OBJS += meta-dso.o err.o  # these come from liballocs proper XXX one-DSO does not like this

C_DEPS := $(filter-out start.o,$(patsubst %.o,.%.d,$(OBJS)))
DEPS := $(C_DEPS)

$(C_DEPS): .%.d: %.c
	$(CC) -MM $(CFLAGS) "$<" > "$@" || rm -f "$@"

-include $(DEPS)

# exports DT_ALLOCS_BOOTSTRAP_RELA* and defines a rule for baking them into a .h
# ... we keep this separate in case we want to include it elsewhere e.g. src/Makefile
include allocsld.h.mk
allocsld.os-premain.o: premain.c allocsld.h
	$(CC) -c -o $@ $< $(CFLAGS) $(CPPFLAGS)
allocsld.os-premain.o: CPPFLAGS += -include allocsld.h \
  -DRELA_DT_VALUE=DT_ALLOCS_BOOTSTRAP_RELA \
  -DRELASZ_DT_VALUE=DT_ALLOCS_BOOTSTRAP_RELASZ \
  -DRELAENT_DT_VALUE=DT_ALLOCS_BOOTSTRAP_RELAENT

# We pull in parts of librunt... its headers should define get_exe_command_basename etc.
CFLAGS += -DIN_LIBRUNT_DSO
# We must use the BFD-based linker (ld.bfd) -- gold doesn't work
# (it won't generate the donald.lds linker script, though I'm not yet sure why).
allocsld.so allocsld-plain.os: LDFLAGS += -fuse-ld=bfd
allocsld.so allocsld-plain.os: LDFLAGS += -nostdlib -nostartfiles
allocsld.so: LDFLAGS += -L$(LIBSYSTRAP)/build/$(shell uname -m) \
   -L$(LIBRUNT)/build/$(if $(DEBUG),debug,opt)-$(shell uname -m) \
   -Wl,--spare-dynamic-tags,2 -Wl,-soname=allocsld.so -Wl,-Bsymbolic
allocsld.so: LDLIBS += -Wl,--exclude-libs=libsystrap.a:librunt_preload.a \
   -lsystrap -lrunt_preload # HACK: use preload lib as it's more often built

# We use the 'dynappend' tool to add a DT_DEBUG entry to our .dynamic section.
# Normally only an executable gets these. But we are an executable, in the
# 'invoked' case, so a debugger will sometimes want to look at our DT_DEBUG.
# We use an outrageous hack to make this point to the 'real' _r_debug structure.
# FIXME: is this hack really necessary? Does debugging work when the ld.so is
# 'invoked'? I think it does, but the ld.so lacks a DT_DEBUG, so would be good
# to understand how it does so.
DYNAPPEND ?= $(ELFTIN)/dynappend/dynappend
# FIXME: localize all global symbols except maybe _start?
allocsld.so: allocsld.lds $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -shared -o "$@" \
            $(filter-out %.lds,$+) \
            -Wl,-Bstatic $(LIBC_ARCHIVE) -Wl,-Bsymbolic $(LDLIBS) \
            -T $(filter %.lds,$+)
	$(DYNAPPEND) $@ 21 # add DT_DEBUG
# We need to rename the relocation sections in the output. Changing
# them from RELA to PROGBITS is not enough; let's do both.
allocsld-plain.os: LDLIBS += -Wl,--exclude-libs=libsystrap.a:librunt_preload.a:$(notdir $(LIBC_ARCHIVE))
OBJCOPY ?= objcopy
READELF ?= readelf
# FIXME: find this more sensibly
REL2DATA ?= $(ELFTIN)/rel2data/rel2data
UNDPROT ?= $(ELFTIN)/undprot/undprot
%-undprot.o: %.o
	cp $< $@ && $(UNDPROT) $@ || (rm -f "$@"; false)
allocsld-plain.os: $(patsubst %.o,%-undprot.o,$(filter-out premain.o,$(OBJS)) allocsld.os-premain.o)
	$(CC) $(CFLAGS) $(LDFLAGS) -Wl,-r -no-pie -fno-lto \
        -Wl,--gc-sections -Wl,--gc-keep-exported \
        -o "$@" -Bstatic $+ $(LIBC_ARCHIVE) $(LDLIBS)

allocsld.os: allocsld-plain.os
	{ rm -f $@; tmpf=$$(mktemp) && cp "$<" "$$tmpf" && \
     $(REL2DATA) "$$tmpf" && \
     $(OBJCOPY) `for s in malloc calloc free malloc_usable_size realloc; do \
        printf "%s %s " --localize-symbol "$$s" ; done` \
        `for s in $$( $(READELF) -WS "$$tmpf" | sed -n '/^[[:blank:]]*\[[0-9 ]\+\][[:blank:]]*\.\(rela[a-zA-Z_\.]*\).*/ {s//\1/;p}' | tee /dev/stderr ); do \
        printf "%s %s " --rename-section ".$$s=.bootstrap_$$s" ; done` \
        "$$tmpf" "$@"; };  status=$$?; rm -f "$$tmpf"; test $$status -eq 0 || (rm -f "$@"; false)
# By pulling in $(LIBC_ARCHIVE), we get a load of global symbols.
# But unlike allocsld.so where they are mostly harmless (the loader does not
# participate in linking, so its dynsym exports are irrelevant), these really
# screw things up for us. What do we want? Roughly we want the --exclude-libs
# treatment to apply when we link into liballocs_preload.so, *except*
# for the subset of symbols that do appear in allocsld.os that are also exported
# for dynamic linking. Tentative: there should not be any?
#
# I think we want to localize malloc

# FIXME: including code here is not nice. Why not just call a function?
# I think it's because we can't anticipate what locals our function will
# want to receive from the calling context. Maybe instead do an #include?
# Then we would put the code quoted below into its own .h or .inc file for
# inclusion.
main.o: CFLAGS += -DCHAIN_LOADER \
  -DCHAIN_LOADER_COVER_TRACKS_H='"$(shell pwd)/cover-tracks.h"' \
  -DCHAIN_LOADER_COVER_TRACKS_INC='"$(shell pwd)/cover-tracks.inc.c"'

start.o: start.S
	$(CC) -c -o $@ $<
# We need to ensure we don't have any pages of 'hole'
# in between the two segments. But how? How does the
# break in segments even get made? The data segment
# seems to be created between here and DATA_SEGMENT_END.
#
# DATA_SEGMENT_ALIGN is tricky; recall my bug report
# https://sourceware.org/bugzilla/show_bug.cgi?id=19203
#
# Use of DATA_SEGMENT_ALIGN will *always* bump to a new
# MAXPAGESIZE-sized vaddr. Its different cases are about
# what offset within that 'big page' we resume at. Only
# COMMONPAGESIZE worth of memory or disk space is up for
# grabs, so it's small beer.
#
# Interestingly, my own machine's ld.so is vaddr-contiguous.
#
#  LOAD  0x000000000000 0x000000000000 0x000000000000
#        0x000000000f08 0x000000000f08  R      0x1000
#  LOAD  0x000000001000 0x000000001000 0x000000001000
#        0x00000001db20 0x00000001db20  R E    0x1000
#  LOAD  0x00000001f000 0x00000001f000 0x00000001f000
#        0x0000000073dc 0x0000000073dc  R      0x1000
#  LOAD  0x000000026640 0x000000027640 0x000000027640
#        0x0000000019b8 0x000000001b50  RW     0x1000
#
# i.e. it only bumps to a COMMONPAGESIZE boundary. If I
# just use COMMONPAGESIZE as arg to DATA_SEGMENT_ALIGN,
# it *should* work. But might not be usable on a system
# with MAXPAGESIZE-sized pages? Hmm. I think the loader
# would still have to deal with it. The ELF64 spec just
# says that p_offset and p_addr must be congruent modulo
# p_align. AH, but it couldn't! The consequence of big
# pages is that it can't set up those permissions at fine
# granularity.
#
# (I had thought the following, i.e. hacking the phdrs
# might be another way to do it. It would be more robust,
# in that it would still let us do big-page alignment.)
# What we want to do is avoid holes in the phdrs, for ANY
# page size. So it's really about the phdrs' vaddr and
# memsz, not the offsets etc. That means I think we need
# to wheel out the phdr-hacking scripts.
allocsld.lds: $(shell which ld) $(THIS_MAKEFILE)
	USE_LD=ld.bfd $(CC)   -nostdlib -nostartfiles -shared \
      -Wl,--verbose 2>&1 |  \
        LC_ALL=C \
          sed -e '/^=========/,/^=========/!d;/^=========/d'    \
              -e 's/\. = .* + SIZEOF_HEADERS;/& _begin = . - SIZEOF_HEADERS;/' \
              -e 's/\. = DATA_SEGMENT_ALIGN.*/. = DATA_SEGMENT_ALIGN (CONSTANT (COMMONPAGESIZE), CONSTANT (COMMONPAGESIZE));/' \
          > "$@" || (rm -f $@; false)

clean:
	rm -f allocsld.lds allocsld.so $(OBJS) $(DEPS)

install uninstall: ; # done by the top-level Makefile

malloc-patcher-self-test: return-hook.o malloc-patcher-with-main.o
	$(CC) -o $@ $+ $(LDFLAGS) $(LDLIBS)

malloc-patcher-with-main.o: malloc-patcher.c
	$(CC) -o $@ -c $< -DSELF_TEST $(CFLAGS) $(CPPFLAGS)

malloc-patcher-self-test: LDFLAGS += -fno-lto -L$(LIBSYSTRAP)/build/$(shell uname -m) -L$(LIBRUNT)/build/$(if $(DEBUG),debug,opt)-$(shell uname -m)

#   -Wl,--defsym,__wrap___runt_files_notify_load=__runt_files_notify_load \
#   -Wl,--defsym,__wrap___runt_files_metadata_by_addr=__runt_files_metadata_by_addr

malloc-patcher-self-test: LDLIBS += -Wl,-Bstatic -lsystrap -lrunt_preload -Wl,-Bdynamic

