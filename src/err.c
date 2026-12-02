#define _GNU_SOURCE
#include <stdio.h>

/* If we are linking librunt, as we usually are, we will get this from there.
 * But otherwise don't! E.g. from allocsld, don't pull in librunt. */
FILE *stream_err __attribute__((weak));
#include "liballocs_private.h"

int __liballocs_debug_level;

/* Not there in allocsld, which has no heap to index. */
extern struct big_allocation *__brk_bigalloc __attribute__((weak));

__attribute__((visibility("hidden")))
FILE *get_stream_err(void)
{
	static FILE *opened;
	if (opened) return opened;
	// figure out where our output goes
	const char *errvar = getenv("LIBALLOCS_ERR");
	if (errvar)
	{
		/* fopen mallocs, and until the brk allocator is set up our malloc
		 * hooks can't index the chunk, so use stderr until then. */
		if (&__brk_bigalloc && !__brk_bigalloc) return stderr;
		// try opening it, once
		opened = fopen(errvar, "w");
		if (!opened)
		{
			opened = stderr;
			debug_printf(0, "could not open %s for writing\n", errvar);
		}
		stream_err = opened;
	} else stream_err = stderr;
	assert(stream_err);
	return stream_err;
}

const char *__liballocs_errstring(struct liballocs_err *err)
{
	return err->message;
}
