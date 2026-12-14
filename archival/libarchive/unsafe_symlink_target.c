/* vi: set sw=4 ts=4: */
/*
 * Licensed under GPLv2 or later, see file LICENSE in this source tree.
 */
#include "libbb.h"
#include "bb_archive.h"

/* A link that has to wait for the end of the archive, with the owner the
 * symlink gets once it exists. names: linkname, NUL, target, NUL. */
struct link_placeholder {
	uid_t uid;
	gid_t gid;
	char hard_link;
	char names[1];
};

void FAST_FUNC create_or_remember_link(llist_t **link_placeholders,
		const char *target,
		const char *linkname,
		int hard_link,
		uid_t uid, gid_t gid)
{
	if (hard_link || target[0] == '/' || strstr(target, "..")) {
		struct link_placeholder *p;

		p = xzalloc(sizeof(*p) + strlen(linkname) + 1 + strlen(target));
		p->uid = uid;
		p->gid = gid;
		p->hard_link = hard_link;
		strcpy(stpcpy(p->names, linkname) + 1, target);
		llist_add_to_end(link_placeholders, p);
		return;
	}
	if (symlink(target, linkname) != 0) {
		/* shared message */
		bb_perror_msg_and_die("can't create %slink '%s' to '%s'",
			"sym", linkname, target
		);
	}
	/* -1 leaves an id as it is. Errors are ignored, as for other files */
	lchown(linkname, uid, gid);
}

void FAST_FUNC create_links_from_list(llist_t *list)
{
	while (list) {
		struct link_placeholder *p = (void *)list->data;
		char *target;

		target = p->names + strlen(p->names) + 1;
		if ((p->hard_link ? link : symlink) (target, p->names)) {
			/* shared message */
			bb_error_msg_and_die("can't create %slink '%s' to '%s'",
				p->hard_link ? "hard" : "sym",
				p->names, target
			);
			/* Note: GNU tar 1.34 errors out only _after_ all links are (attempted to be) created */
		}
		/* A hard link has its file's owner */
		if (!p->hard_link)
			lchown(p->names, p->uid, p->gid);
		list = list->link;
	}
}
