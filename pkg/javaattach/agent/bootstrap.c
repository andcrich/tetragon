// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

/*
 * A libc-neutral JVMTI entry point. Build without libc or libdl dependencies;
 * HotSpot already has the dynamic loader symbols in its process. The real
 * agent is beside this library, so the same -agentpath works with either libc.
 */
extern void *dlopen(const char *, int);
extern void *dlsym(void *, const char *);
extern int dladdr(const void *, void *);
extern long write(int, const void *, unsigned long);

typedef struct {
	const char *name;
	void *base;
	const char *symbol;
	void *address;
} tg_dl_info;

typedef int (*tg_agent_entry)(void *, char *, void *);
typedef void (*tg_agent_unload)(void *);

/* NRI can recognize a bundle even if both implementation files are absent. */
const int tg_java_bundle_version = 1;

static tg_agent_unload selected_unload;

static void report(const char *message)
{
	unsigned long len = 0;
	while (message[len] != '\0')
		len++;
	(void)write(2, message, len);
}

static void *load_agent(void)
{
	tg_dl_info info = {0};
	char path[4096];
	unsigned long slash = 0, len = 0;
	const char *implementation;
	void *self;
	void *agent;

	if (!dladdr((const void *)&load_agent, &info) || !info.name) {
		report("tetragon-jvmti: bootstrap path unavailable\n");
		return 0;
	}
	for (; info.name[len] != '\0'; len++) {
		if (len >= sizeof(path) - 32) {
			report("tetragon-jvmti: bootstrap path too long\n");
			return 0;
		}
		if (info.name[len] == '/')
			slash = len + 1;
	}
	if (!slash) {
		report("tetragon-jvmti: bootstrap path is relative\n");
		return 0;
	}
	for (len = 0; len < slash; len++)
		path[len] = info.name[len];

	self = dlopen((const char *)0, 2 /* RTLD_NOW */);
	implementation = self && dlsym(self, "gnu_get_libc_version") ?
		"tetragon-jvmti-glibc.so" : "tetragon-jvmti-musl.so";
	for (unsigned long i = 0; implementation[i] != '\0'; i++)
		path[len++] = implementation[i];
	path[len] = '\0';
	agent = dlopen(path, 2 /* RTLD_NOW */);
	if (!agent)
		report("tetragon-jvmti: implementation load failed\n");
	return agent;
}

int Agent_OnLoad(void *vm, char *options, void *reserved)
{
	void *agent = load_agent();
	tg_agent_entry entry;
	if (!agent)
		return 0; /* Do not prevent an otherwise healthy JVM from starting. */
	entry = (tg_agent_entry)dlsym(agent, "Agent_OnLoad");
	selected_unload = (tg_agent_unload)dlsym(agent, "Agent_OnUnload");
	return entry ? entry(vm, options, reserved) : 0;
}

int Agent_OnAttach(void *vm, char *options, void *reserved)
{
	void *agent = load_agent();
	tg_agent_entry entry;
	if (!agent)
		return -1;
	entry = (tg_agent_entry)dlsym(agent, "Agent_OnAttach");
	selected_unload = (tg_agent_unload)dlsym(agent, "Agent_OnUnload");
	return entry ? entry(vm, options, reserved) : -1;
}

void Agent_OnUnload(void *vm)
{
	if (selected_unload)
		selected_unload(vm);
}
