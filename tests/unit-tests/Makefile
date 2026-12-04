THIS_MAKEFILE := $(lastword $(MAKEFILE_LIST))
LIBALLOCS_BASE := $(realpath $(dir $(THIS_MAKEFILE))/../..)

# The unit tests live in the liballocs source, guarded by UNIT_TEST; see src/Makefile.
# Don't pass on the allocscc flags that tests/Makefile exports.
default:
	env -u CC -u CPPFLAGS -u CFLAGS -u LDFLAGS -u LDLIBS $(MAKE) -C $(LIBALLOCS_BASE)/src TEST=1 unit-tests
