#include <stdlib.h>
#include "liballocs.h"

extern struct uniqtype __uniqtype__int;
int *dso_malloc_caller(size_t);

int main(void)
{
	int *chunk = dso_malloc_caller(42 * sizeof (int));
	struct uniqtype *u = __liballocs_get_alloc_type(chunk);
	assert(u);
	// typed by our sizeof, though malloc() was called in the DSO
	assert(UNIQTYPE_IS_ARRAY_TYPE(u));
	assert(UNIQTYPE_ARRAY_ELEMENT_TYPE(u) == &__uniqtype__int);
	chunk[0] = 42;
	return 0;
}
