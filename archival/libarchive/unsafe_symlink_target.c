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
		// shared message
		bb_perror_msg_and_die("can't create %slink '%s' to '%s'",
			"sym", linkname, target
		);
	}
	/* -1 leaves an id as it is. Errors are ignored, as for other files */
	lchown(linkname, uid, gid);
}

static int all_dir_components_are_dirs(char *path)
{
	struct stat sb;
	char *slash;

	slash = path;
	while ((slash = strchr(slash, '/')) != NULL) {
		int ok;
		*slash = '\0';
		ok = (lstat(path, &sb) == 0 && S_ISDIR(sb.st_mode));
		*slash++ = '/';
		if (!ok)
			return 0;
	}
	return 1;
}

void FAST_FUNC create_links_from_list(llist_t *list)
{
	// This idea sounds better (fewer file ops):
	//  Create hardlinks first, then symlinks.
	// ^^^ but it breaks the "hardlink to symlink" case:
	//  mkdir dir
	//  >dir/a
	//  ln -s ../dir/a dir/b
	//  ln dir/b dir/c
	//  mkdir new; tar cf - dir/a dir/b dir/c | tar -C new -xvf -
	// On extract, 'c' will have no 'b' to be a hardlink to.

	while (list) {
		struct link_placeholder *p = (void *)list->data;
		char *target;
		char *linkname = p->names;

		target = linkname + strlen(linkname) + 1;

		// Check whether the linkname has suspicious components:
		// SYMLINK_OUTSIDE_EXTRACT_DIR/etc/passwd sort of thing.
		// (Our delayed creation of symlinks is not defending against it,
		// we could create SYMLINK_OUTSIDE_EXTRACT_DIR ourself!)
		// A hard link's file is looked up by path too, and the same chain
		// leads that lookup out: "portal" made at once and pointing at
		// "gate", gate a delayed link to "..", then a hard link to
		// portal/FILE brings a file from outside into the tree, and
		// whoever writes it there writes the outside one. tar records
		// the path it walked to the first copy, so a real archive never
		// has a symlink in it.
		if (!all_dir_components_are_dirs(linkname)
		 || (p->hard_link && !all_dir_components_are_dirs(target))
		) {
			errno = ENOTDIR;
			goto err;
		}
		if ((p->hard_link ? link : symlink) (target, linkname)) {
			// shared message
 err:
			bb_perror_msg_and_die("can't create %slink '%s' to '%s'",
				p->hard_link ? "hard" : "sym",
				linkname, target
			);
			// Note: GNU tar 1.34 errors out only _after_ all links are (attempted to be) created
			// We bail out at once
		}
		/* A hard link has its file's owner */
		if (!p->hard_link)
			lchown(linkname, p->uid, p->gid);
		list = list->link;
	}
}
