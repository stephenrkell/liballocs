#define _GNU_SOURCE
#include <stdio.h>
#include <link.h>
#include "librunt.h"
#include "liballocs_private.h"

/* The caller supplies the buffer; see the macro in liballocs_private.h. */
const char *format_symbolic_address_into(const void *addr, char *buf, size_t bufsz)
{
	Dl_info info = fake_dladdr_with_cache(addr);

	snprintf(buf, bufsz, "%s`%s+%p",
		info.dli_fname ? basename(info.dli_fname) : "unknown", 
		info.dli_sname ? info.dli_sname : "unknown", 
		info.dli_saddr
			? (void*)((char*) addr - (char*) info.dli_saddr)
			: NULL);
		
	buf[bufsz - 1] = '\0';
	
	return buf;
}

