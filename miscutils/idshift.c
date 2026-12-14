/* vi: set sw=4 ts=4: */
/*
 * idshift - move a rootfs into, or out of, a user namespace's id range
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
//config:config IDSHIFT
//config:	bool "idshift"
//config:	default y
//config:	help
//config:	Move the owner of every file in a tree up or down by a fixed
//config:	amount, for a container whose root is mapped to an ordinary
//config:	user. File capabilities and POSIX ACLs follow their files.

//applet:IF_IDSHIFT(APPLET(idshift, BB_DIR_USR_BIN, BB_SUID_DROP))

//kbuild:lib-$(CONFIG_IDSHIFT) += idshift.o

//usage:#define idshift_trivial_usage
//usage:       "[-r] BASE DIR"
//usage:#define idshift_full_usage "\n\n"
//usage:       "Move the owner of everything under DIR up by BASE,\n"
//usage:       "for a container that runs in a user namespace.\n"
//usage:       "Ids 0-65535 move, nothing is followed out of DIR.\n"
//usage:       "DIR itself is given to the root of the side it lands on.\n"
//usage:       "Moving up removes device nodes, overlay whiteouts aside.\n"
//usage:     "\n	-r	Move them back down"

#include <sys/xattr.h>
#include <linux/capability.h>
#include <linux/limits.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/xattr.h>
#include "libbb.h"
#include "common_bufsiz.h"

/* How many ids a container gets */
#define ID_RANGE 65536u

struct globals {
	uint32_t base;
	smallint back;
	/* The kernel knows capabilities that name their root (4.14) */
	smallint ns_caps;
	smallint failed;
	dev_t dev;
	char *buf;
	unsigned moved, there, foreign, caps, acls, mounts, nodes, removed;
} FIX_ALIASING;
#define G (*(struct globals*)bb_common_bufsiz1)
#define INIT_G() do { setup_common_bufsiz(); memset(&G, 0, sizeof(G)); } while (0)

static void failed(const char *path, const char *what)
{
	bb_perror_msg("%s: %s", path, what);
	G.failed = 1;
}

/* The one rule for owners, capability roots and ACL entries.
 * 1: moved. 0: already where it is going. -1: belongs to neither side. */
static int shift_id(uint32_t *id)
{
	uint32_t from = G.back ? G.base : 0;
	uint32_t to = G.back ? 0 : G.base;

	if (*id - from < ID_RANGE) {
		*id = *id - from + to;
		return 1;
	}
	return *id - to < ID_RANGE ? 0 : -1;
}

/* An ACL's named user and group entries carry ids of their own.
 * Nothing here depends on the owner, so a second run changes nothing. */
static void shift_acl(const char *path, const char *name)
{
	struct posix_acl_xattr_header *head = (void *)G.buf;
	struct posix_acl_xattr_entry *e;
	smallint changed = 0;
	ssize_t n;

	n = lgetxattr(path, name, G.buf, XATTR_SIZE_MAX);
	if (n < 0) {
		if (errno != ENODATA && errno != ENOTSUP)
			failed(path, name);
		return;
	}
	if (n < (ssize_t)sizeof(*head)
	 || head->a_version != SWAP_LE32(POSIX_ACL_XATTR_VERSION)
	) {
		return;
	}
	for (e = (void *)(head + 1); (char *)(e + 1) <= G.buf + n; e++) {
		unsigned tag = SWAP_LE16(e->e_tag);
		uint32_t id = SWAP_LE32(e->e_id);

		if ((tag == ACL_USER || tag == ACL_GROUP) && shift_id(&id) > 0) {
			e->e_id = SWAP_LE32(id);
			changed = 1;
		}
	}
	if (!changed)
		return;
	if (lsetxattr(path, name, G.buf, n, 0) < 0)
		failed(path, name);
	else
		G.acls++;
}

/* The capability the chown took away goes back on, naming the root it
 * now belongs to. Revision 2 has no root field and means id 0; the kernel
 * honours it for the filesystem's own root only. Revision 3 names one. */
static void put_caps(const char *path, ssize_t n)
{
	uint32_t *w = (void *)G.buf;
	uint32_t magic = SWAP_LE32(w[0]);
	uint32_t rev = magic & VFS_CAP_REVISION_MASK;

	if (rev == VFS_CAP_REVISION_1 && n == XATTR_CAPS_SZ_1) {
		/* Revision 2 with its upper words empty says the same, and
		 * a kernel from 4.14 on takes no revision 1 back */
		memset(w + 3, 0, XATTR_CAPS_SZ_2 - XATTR_CAPS_SZ_1);
		rev = VFS_CAP_REVISION_2;
		n = XATTR_CAPS_SZ_2;
	}
	if ((rev == VFS_CAP_REVISION_2 && n == XATTR_CAPS_SZ_2)
	 || (rev == VFS_CAP_REVISION_3 && n == XATTR_CAPS_SZ_3)
	) {
		uint32_t root = rev == VFS_CAP_REVISION_3 ? SWAP_LE32(w[5]) : 0;

		shift_id(&root);
		/* Before 4.14 revision 3 is unknown and execve() of such a file
		 * fails with EINVAL, while revision 2 works inside a user
		 * namespace there. So an old kernel gets back what it had,
		 * unless the root came out as 0, which revision 2 can say. */
		if (root == 0 || G.ns_caps) {
			rev = root ? VFS_CAP_REVISION_3 : VFS_CAP_REVISION_2;
			n = root ? XATTR_CAPS_SZ_3 : XATTR_CAPS_SZ_2;
			w[5] = SWAP_LE32(root);
		}
		w[0] = SWAP_LE32((magic & ~VFS_CAP_REVISION_MASK) | rev);
	}
	/* Anything else is put back as it was found */
	if (lsetxattr(path, XATTR_NAME_CAPS, G.buf, n, 0) < 0)
		failed(path, XATTR_NAME_CAPS);
	else
		G.caps++;
}

/* Paths, not descriptors: the tree has to be at rest, which is why the
 * container is stopped first. Nothing here follows a link. */
static void shift_one(const char *path, const struct stat *st)
{
	uint32_t uid = st->st_uid;
	uint32_t gid = st->st_gid;
	int ru, rg;
	ssize_t capn = -1;

	/* A container in a user namespace cannot make a device node, so one in
	 * its tree came with it: from a tarball, which is unpacked by the
	 * device's root, or from the root it had while it was privileged.
	 * Moved into its range, the container's root could open it wherever
	 * the tree is not mounted nodev, and a raw disk is the whole device.
	 * So it goes, whoever owns it now. A 0:0 character node is an overlay
	 * whiteout, which nothing can open and Docker's layers are full of. */
	if (!G.back && (S_ISBLK(st->st_mode) || S_ISCHR(st->st_mode))
	 && st->st_rdev != 0
	) {
		if (unlink(path) < 0)
			failed(path, "unlink");
		else {
			bb_error_msg("%s: device node removed", path);
			G.removed++;
		}
		return;
	}

	if (!S_ISLNK(st->st_mode)) {
		shift_acl(path, XATTR_NAME_POSIX_ACL_ACCESS);
		if (S_ISDIR(st->st_mode))
			shift_acl(path, XATTR_NAME_POSIX_ACL_DEFAULT);
	}

	ru = shift_id(&uid);
	rg = shift_id(&gid);
	if (ru < 0 || rg < 0)
		G.foreign++;
	if (ru <= 0 && rg <= 0) {
		/* A second name of a file already done, or a second run */
		if (ru == 0 && rg == 0)
			G.there++;
		return;
	}

	if (S_ISREG(st->st_mode)) {
		capn = lgetxattr(path, XATTR_NAME_CAPS, G.buf, XATTR_SIZE_MAX);
		if (capn < 0 && errno != ENODATA && errno != ENOTSUP) {
			/* Unread, the chown would destroy it without a word */
			failed(path, XATTR_NAME_CAPS);
			return;
		}
	}
	if (lchown(path, uid, gid) < 0) {
		/* A security module can keep even root off a device node: Baseband
		 * Guard refuses any change to a block node it does not know. Only
		 * moving down gets here (up removes them), where the root it lands
		 * with is the host's own and an owner means nothing new, so it
		 * stays as it is rather than stopping the conversion. Anything
		 * else still does. Its ACL entries were moved above all the same,
		 * where a node that could be moved would have them. */
		if ((S_ISBLK(st->st_mode) || S_ISCHR(st->st_mode))
		 && (errno == EPERM || errno == EACCES)
		) {
			bb_perror_msg("%s: device node left as it was", path);
			G.nodes++;
			return;
		}
		failed(path, "chown");
		return;
	}
	G.moved++;

	/* A kill between the chown and the two writes below costs this one
	 * file its setuid bit or its capability: the next run sees the owner
	 * in place and skips it. Two syscalls wide, and only on such files. */
	if (S_ISREG(st->st_mode) && (st->st_mode & (S_ISUID | S_ISGID))
	 && chmod(path, st->st_mode & 07777) < 0
	) {
		failed(path, "chmod");
	}
	if (capn > 0)
		put_caps(path, capn);
}

/* DIR is the container's "/", and its owner is how the runtime tells
 * which side a tree is on: exactly the root of that side, or it is not
 * recognised. A tarball can leave "/" to anybody, so the rule for the rest
 * would give a marker nobody reads. It goes to the root, whatever it was. */
static void shift_top(const char *dir, const struct stat *st)
{
	uint32_t root = G.back ? 0 : G.base;

	shift_acl(dir, XATTR_NAME_POSIX_ACL_ACCESS);
	shift_acl(dir, XATTR_NAME_POSIX_ACL_DEFAULT);
	if (st->st_uid == root && st->st_gid == root)
		G.there++;
	else if (lchown(dir, root, root) < 0)
		failed(dir, "chown");
	else
		G.moved++;
}

static int FAST_FUNC visit(struct recursive_state *state,
		const char *path, struct stat *st)
{
	/* A leftover mount under a rootfs is somebody else's files.
	 * ponytail: st_dev cannot see a bind mount from the same filesystem;
	 * compare mount ids from /proc/self/mountinfo if one ever shows up. */
	if (st->st_dev != G.dev) {
		G.mounts++;
		return SKIP;
	}
	/* DIR itself is shift_top()'s */
	if (state->depth != 0)
		shift_one(path, st);
	return TRUE;
}

int idshift_main(int argc, char **argv) MAIN_EXTERNALLY_VISIBLE;
int idshift_main(int argc UNUSED_PARAM, char **argv)
{
	struct stat st, root;
	const char *dir;

	INIT_G();
	G.back = getopt32(argv, "^" "r" "\0" "=2");
	argv += optind;
	/* The two ranges must not touch, and no id may reach (uid_t)-1,
	 * which chown reads as "leave it" */
	G.base = xatou_range(argv[0], ID_RANGE, UINT_MAX - ID_RANGE);
	dir = argv[1];
	G.buf = xmalloc(XATTR_SIZE_MAX);
	G.ns_caps = get_linux_version_code() >= KERNEL_VERSION(4, 14, 0);

	if (lstat(dir, &st) < 0)
		bb_simple_perror_msg_and_die(dir);
	if (!S_ISDIR(st.st_mode))
		bb_error_msg_and_die("%s: not a directory", dir);
	G.dev = st.st_dev;
	/* Never the system this runs on */
	if (stat("/", &root) == 0 && root.st_dev == st.st_dev && root.st_ino == st.st_ino)
		bb_error_msg_and_die("%s: is /", dir);

	/* A tree whose top is moved is one a normal start refuses, and one
	 * whose top is not is one an unprivileged start refuses. So the top
	 * goes first on the way up and last on the way down, and a run that
	 * dies halfway leaves a tree nobody will boot until it is run again. */
	if (!G.back) {
		shift_top(dir, &st);
		if (G.failed)
			return EXIT_FAILURE;
	}
	if (!recursive_action(dir, ACTION_RECURSE, visit, visit, NULL))
		G.failed = 1;
	if (G.back && !G.failed)
		shift_top(dir, &st);

	printf("%u moved, %u already there, %u outside both ranges, "
		"%u capabilities, %u ACLs, %u on another filesystem",
		G.moved, G.there, G.foreign, G.caps, G.acls, G.mounts);
	if (G.removed)
		printf(", %u device nodes removed", G.removed);
	if (G.nodes)
		printf(", %u device nodes left as they were", G.nodes);
	printf("\n");
	return G.failed;
}
