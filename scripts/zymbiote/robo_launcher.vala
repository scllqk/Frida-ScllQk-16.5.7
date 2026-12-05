	private class RoboLauncher : Object {
		public signal void spawn_added (HostSpawnInfo info);
		public signal void spawn_removed (HostSpawnInfo info);

		public weak LinuxHostSession host_session {
			get;
			construct;
		}

		public Cancellable io_cancellable {
			get;
			construct;
		}

		private string? server_name;
		private Socket? server_socket;
		private Gee.Map<uint, ZymbiotePatches> zymbiote_patches = new Gee.HashMap<uint, ZymbiotePatches> ();
		private Gee.Map<uint, ZymbioteConnection> zymbiote_connections = new Gee.HashMap<uint, ZymbioteConnection> ();

		private bool spawn_gating_enabled = false;
		private Gee.HashMap<string, __PROC_PROMISE__<uint>> spawn_requests = new Gee.HashMap<string, __PROC_PROMISE__<uint>> ();
		private Gee.HashMap<uint, HostSpawnInfo?> pending_spawn = new Gee.HashMap<uint, HostSpawnInfo?> ();

		public RoboLauncher (LinuxHostSession host_session, Cancellable io_cancellable) {
			Object (
				host_session: host_session,
				io_cancellable: io_cancellable
			);
		}

		private static void diag (string message) {
			try {
				var stream = FileStream.open ("/data/local/tmp/zymdiag", "a");
				if (stream != null) {
					stream.puts (message + "\n");
					stream.flush ();
				}
			} catch (FileError e) {
			}
		}

		public async void preload (Cancellable? cancellable) throws Error, IOError {
			yield ensure_loaded (cancellable);
		}

		public async void close (Cancellable? cancellable) throws IOError {
			foreach (var request in spawn_requests.values.to_array ())
				request.reject (new Error.INVALID_OPERATION ("Cancelled by shutdown"));
			spawn_requests.clear ();

			if (server_socket != null) {
				server_socket.close ();
				server_socket = null;
			}

			foreach (var e in zymbiote_patches.entries) {
				uint pid = e.key;
				var patches = e.value;
				try {
					Posix.kill ((Posix.pid_t) pid, Posix.Signal.STOP);
					yield wait_until_stopped (pid, cancellable);
					try {
						patches.revert (open_process_memory (pid));
					} finally {
						Posix.kill ((Posix.pid_t) pid, Posix.Signal.CONT);
					}
				} catch (Error e) {
				}
			}
			zymbiote_patches.clear ();
		}

		public async void enable_spawn_gating (Cancellable? cancellable) throws Error, IOError {
			yield ensure_loaded (cancellable);
			spawn_gating_enabled = true;
		}

		public async void disable_spawn_gating (Cancellable? cancellable) throws Error, IOError {
			spawn_gating_enabled = false;

			var pending = pending_spawn.values.to_array ();
			pending_spawn.clear ();
			foreach (var spawn in pending) {
				spawn_removed (spawn);
				host_session.resume.begin (spawn.pid, io_cancellable);
			}
		}

		public HostSpawnInfo[] enumerate_pending_spawn () {
			var result = new HostSpawnInfo[pending_spawn.size];
			var index = 0;
			foreach (var spawn in pending_spawn.values)
				result[index++] = spawn;
			return result;
		}

		public async uint spawn (string program, HostSpawnOptions options, Cancellable? cancellable) throws Error, IOError {
			string package = program;

			if (options.has_argv)
				throw new Error.NOT_SUPPORTED ("The 'argv' option is not supported when spawning Android apps");

			if (options.has_envp)
				throw new Error.NOT_SUPPORTED ("The 'envp' option is not supported when spawning Android apps");

			if (options.has_env)
				throw new Error.NOT_SUPPORTED ("The 'env' option is not supported when spawning Android apps");

			if (options.cwd.length > 0)
				throw new Error.NOT_SUPPORTED ("The 'cwd' option is not supported when spawning Android apps");

			if (options.stdio != INHERIT)
				throw new Error.NOT_SUPPORTED ("Redirected stdio is not supported when spawning Android apps");

			var entrypoint = PackageEntrypoint.parse (package, options);

			diag ("spawn: ensure_loaded start");
			try {
				yield ensure_loaded (cancellable);
			} catch (Error e) {
				diag ("spawn: ensure_loaded error: " + e.message);
				throw e;
			}
			diag ("spawn: ensure_loaded done");

			var system_server_agent = host_session.system_server_agent;

			var process_name = yield system_server_agent.get_process_name (package, entrypoint.uid, cancellable);
			diag ("spawn: process_name=" + process_name);

			if (spawn_requests.has_key (process_name))
				throw new Error.INVALID_OPERATION ("Spawn already in progress for the specified package name");

			var request = new __PROC_PROMISE__<uint> ();
			spawn_requests[process_name] = request;

			uint pid = 0;
			try {
				diag ("spawn: stop_package");
				yield system_server_agent.stop_package (package, entrypoint.uid, cancellable);
				diag ("spawn: start_package");
				yield system_server_agent.start_package (package, entrypoint, cancellable);
				diag ("spawn: start_package returned");

				var timeout = new TimeoutSource.seconds (20);
				timeout.set_callback (() => {
					request.reject (new Error.TIMED_OUT ("Unexpectedly timed out while waiting for app to launch"));
					return false;
				});
				timeout.attach (MainContext.get_thread_default ());
				try {
					pid = yield request.future.wait_async (cancellable);
				} finally {
					timeout.destroy ();
				}
			} catch (GLib.Error e) {
				if (!spawn_requests.unset (process_name)) {
					var pending_pid = request.future.value;
					if (pending_pid != 0)
						host_session.resume.begin (pending_pid, io_cancellable);
				}
				throw_api_error (e);
			}

			return pid;
		}

		public bool try_resume (uint pid) {
			ZymbioteConnection? connection;
			if (!zymbiote_connections.unset (pid, out connection))
				return false;
			connection.resume.begin (io_cancellable);

			HostSpawnInfo? info;
			if (pending_spawn.unset (pid, out info))
				spawn_removed (info);

			return true;
		}

		public bool try_handle_child (HostChildInfo info) {
			return false;
		}

		public void notify_child_resumed (uint pid) {
		}

		public void notify_child_gating_changed (uint pid, uint subscriber_count) {
		}

		private async void ensure_loaded (Cancellable? cancellable) throws Error, IOError {
			if (server_name != null)
				return;

			diag ("ensure: start");

			string name = "/zzmb-zymbiote-" + Uuid.string_random ().replace ("-", "");
			var address = new UnixSocketAddress.with_type (name, -1, UnixSocketAddressType.ABSTRACT);

			try {
				var socket = new Socket (SocketFamily.UNIX, SocketType.STREAM, SocketProtocol.DEFAULT);
				socket.bind (address, true);
				socket.listen ();

				server_name = name;
				server_socket = socket;

				diag ("ensure: socket=" + name);
				handle_zymbiote_connections.begin (socket);
			} catch (GLib.Error e) {
				throw new Error.TRANSPORT ("%s", e.message);
			}

			foreach (HostProcessInfo info in System.enumerate_processes (new ProcessQueryOptions ())) {
				var process_name = info.name;
				if (process_name == "zygote64" || process_name == "usap64") {
					uint pid = info.pid;
					if (!zymbiote_patches.has_key (pid)) {
						diag ("ensure: inject " + process_name + " pid=" + pid.to_string ());
						try {
							yield inject_zymbiote (pid, cancellable);
							diag ("ensure: injected pid=" + pid.to_string ());
						} catch (Error e) {
							diag ("ensure: inject error pid=" + pid.to_string () + ": " + e.message);
							throw e;
						}
					}
				}
			}
		}

		private async void inject_zymbiote (uint pid, Cancellable? cancellable) throws Error, IOError {
			diag ("inject: prepare pid=" + pid.to_string ());
			var prep = prepare_zymbiote_injection (pid, server_name);
			diag ("inject: prepared pid=" + pid.to_string ());

			Posix.kill ((Posix.pid_t) pid, Posix.Signal.STOP);
			diag ("inject: stopped pid=" + pid.to_string ());
			yield wait_until_stopped (pid, cancellable);
			try {
				var patches = new ZymbiotePatches ();
				patches.apply (prep.payload_data, prep.process_memory, prep.payload_base);
				patches.apply (prep.replaced_ptr, prep.process_memory, prep.art_method_slot);
				zymbiote_patches[pid] = patches;
				diag ("inject: patched pid=" + pid.to_string ());
			} finally {
				prep.process_memory.close ();
				Posix.kill ((Posix.pid_t) pid, Posix.Signal.CONT);
				diag ("inject: resumed pid=" + pid.to_string ());
			}
		}

		private class ZymbiotePrepResult : Object {
			public ProcessMemory process_memory;
			public uint64 art_method_slot;
			public uint8[] original_ptr;
			public uint8[] replaced_ptr;
			public uint8[] payload_data;
			public uint64 payload_base;
		}

		private static ZymbiotePrepResult prepare_zymbiote_injection (uint pid, string server_name) throws Error, IOError {
			diag ("prepare: maps pid=" + pid.to_string ());
			var maps = read_maps (pid);
			diag ("prepare: maps count=" + maps.size.to_string ());

			ZMapEntry? app_process = null;
			ZMapEntry? libstagefright = null;
			ZMapEntry? libmedia = null;
			ZMapEntry? libc_map = null;
			ZMapEntry? runtime_map = null;
			var heaps = new Gee.ArrayList<ZHeap> ();

			foreach (var m in maps) {
				if (m.executable && m.path.has_prefix ("/system/bin/app_process")) {
					if (app_process == null)
						app_process = m;
				} else if (m.executable && m.path.has_suffix ("/libstagefright.so")) {
					if (libstagefright == null)
						libstagefright = m;
				} else if (m.executable && m.path.has_suffix ("/libmedia.so")) {
					if (libmedia == null)
						libmedia = m;
				} else if (m.path.has_suffix ("/libc.so")) {
					if (libc_map == null)
						libc_map = m;
				} else if (m.path.has_suffix ("/libandroid_runtime.so")) {
					if (runtime_map == null)
						runtime_map = m;
				} else if (m.flags == "rw-p" && is_boot_heap (m.path)) {
					heaps.add (new ZHeap (m.start, m.end - m.start));
				}
			}

			var payload_map = libstagefright ?? libmedia ?? app_process;
			if (payload_map == null)
				throw new Error.NOT_SUPPORTED ("Unable to pick a payload base");
			if (libc_map == null)
				throw new Error.NOT_SUPPORTED ("Unable to detect libc.so path");
			if (runtime_map == null)
				throw new Error.NOT_SUPPORTED ("Unable to detect libandroid_runtime.so path");
			if (heaps.is_empty)
				throw new Error.NOT_SUPPORTED ("Unable to detect any VM heap candidates");

			uint64 payload_base = payload_map.end - Gum.query_page_size ();

			Gum.ElfModule libc;
			try {
				libc = new Gum.ElfModule.from_file (libc_map.path);
			} catch (Gum.Error e) {
				throw new Error.NOT_SUPPORTED ("Unable to parse libc.so: %s", e.message);
			}

			Gum.ElfModule runtime;
			try {
				runtime = new Gum.ElfModule.from_file (runtime_map.path);
			} catch (Gum.Error e) {
				throw new Error.NOT_SUPPORTED ("Unable to parse libandroid_runtime.so: %s", e.message);
			}

			uint64 set_argv0_address = 0;
			runtime.enumerate_exports (e => {
				if (e.name == "_Z27android_os_Process_setArgV0P7_JNIEnvP8_jobjectP8_jstring") {
					set_argv0_address = runtime_map.start + e.address;
					return false;
				}
				return true;
			});
			if (set_argv0_address == 0)
				throw new Error.NOT_SUPPORTED ("Unable to locate android.os.Process.setArgV0(); please file a bug");
			diag ("prepare: libc=0x" + libc_map.start.to_string ("%llx") + " runtime=0x" + runtime_map.start.to_string ("%llx") + " setArgV0=0x" + set_argv0_address.to_string ("%llx"));
			diag ("prepare: heaps=" + heaps.size.to_string ());
			foreach (var heap in heaps)
				diag ("prepare: heap=0x" + heap.base_address.to_string ("%llx") + " size=0x" + heap.size.to_string ("%llx"));

			var process_memory = open_process_memory (pid);

			var original_ptr = encode_pointer (set_argv0_address);
			var replaced_ptr = encode_pointer (payload_base);

			uint64 art_method_slot = 0;
			foreach (var heap in heaps) {
				art_method_slot = find_art_method_slot_in_heap (heap, original_ptr, process_memory, maps);
				if (art_method_slot != 0)
					break;
			}
			if (art_method_slot == 0) {
				process_memory.close ();
				throw new Error.NOT_SUPPORTED ("Unable to locate method slot; please file a bug");
			}
			diag ("prepare: slot=0x" + art_method_slot.to_string ("%llx"));

			unowned uint8[] payload_template = Frida.Data.Android.get_zymbiote_arm64_bin_blob ().data;
			var payload = new uint8[payload_template.length];
			for (int i = 0; i != payload_template.length; i++)
				payload[i] = payload_template[i];

			var magic = "/zzmb-zymbiote-00000000000000000000000000000000".data;
			var data_offset = find_bytes (payload, magic);
			if (data_offset == -1) {
				process_memory.close ();
				throw new Error.NOT_SUPPORTED ("Unable to locate payload data area");
			}

			for (int i = 0; i != 64; i++)
				payload[data_offset + i] = 0;
			for (int i = 0; i != server_name.length && i != 63; i++)
				payload[data_offset + i] = (uint8) server_name[i];

			diag ("prepare: payload_base=0x" + payload_base.to_string ("%llx"));
			var cursor = data_offset + 64;
			write_pointer_at (payload, cursor, art_method_slot);
			cursor += 8;
			write_pointer_at (payload, cursor, set_argv0_address);
			cursor += 8;

			string[] wanted = { "socket", "connect", "__errno", "getpid", "getppid", "sendmsg", "recv", "close", "raise" };
			var index_of = new Gee.HashMap<string, int> ();
			for (int i = 0; i != wanted.length; i++)
				index_of[wanted[i]] = i;

			var addrs = new uint64[wanted.length];
			uint pending = wanted.length;
			libc.enumerate_exports (e => {
				if (index_of.has_key (e.name)) {
					int idx = index_of[e.name];
					addrs[idx] = libc_map.start + e.address;
					pending--;
				}
				return pending != 0;
			});

			for (int i = 0; i != addrs.length; i++) {
				if (addrs[i] == 0) {
					process_memory.close ();
					throw new Error.NOT_SUPPORTED ("Unable to resolve libc function");
				}
				write_pointer_at (payload, cursor, addrs[i]);
				cursor += 8;
			}

			return new ZymbiotePrepResult () {
				process_memory = process_memory,
				art_method_slot = art_method_slot,
				original_ptr = original_ptr,
				replaced_ptr = replaced_ptr,
				payload_data = payload,
				payload_base = payload_base,
			};
		}

		private class ZMapEntry : Object {
			public uint64 start;
			public uint64 end;
			public string flags;
			public string path;

			public bool executable {
				get { return flags.contains ("x"); }
			}
		}

		private class ZHeap : Object {
			public uint64 base_address;
			public uint64 size;

			public ZHeap (uint64 base_address, uint64 size) {
				this.base_address = base_address;
				this.size = size;
			}
		}

		private static Gee.List<ZMapEntry> read_maps (uint pid) throws Error {
			string contents;
			size_t length;
			try {
				FileUtils.get_contents ("/proc/%u/maps".printf (pid), out contents, out length);
			} catch (FileError e) {
				throw new Error.PROCESS_NOT_FOUND ("%s", e.message);
			}

			var result = new Gee.ArrayList<ZMapEntry> ();
			var re = new Regex ("^([0-9a-f]+)-([0-9a-f]+)\\s+(\\S+)\\s+([0-9a-f]+)\\s+\\S+\\s+\\d+\\s*(.*)$");
			foreach (var line in contents.split ("\n")) {
				MatchInfo info;
				if (!re.match (line, 0, out info))
					continue;

				var entry = new ZMapEntry ();
				entry.start = uint64.parse (info.fetch (1), 16);
				entry.end = uint64.parse (info.fetch (2), 16);
				entry.flags = info.fetch (3);
				entry.path = info.fetch (5);
				if (entry.path.length > 0)
					result.add (entry);
			}
			return result;
		}

		private static bool is_boot_heap (string path) {
			return
				"boot.art" in path ||
				"boot-framework.art" in path ||
				"boot-framework-adservices.art" in path ||
				"dalvik-LinearAlloc" in path ||
				"dalvik-zygote space" in path ||
				"dalvik-non moving space" in path;
		}

		private static uint8[] encode_pointer (uint64 value) {
			var result = new uint8[8];
			for (int i = 0; i != 8; i++)
				result[i] = (uint8) ((value >> (i * 8)) & 0xff);
			return result;
		}

		private static void write_pointer_at (uint8[] data, int offset, uint64 value) {
			for (int i = 0; i != 8; i++)
				data[offset + i] = (uint8) ((value >> (i * 8)) & 0xff);
		}

		private static uint64 find_art_method_slot_in_heap (ZHeap heap, uint8[] needle, ProcessMemory process_memory, Gee.List<ZMapEntry> maps) throws Error, IOError {
			uint64 chunk_size = 4 * 1024 * 1024;
			uint64 offset = 0;
			while (offset < heap.size) {
				uint64 want = chunk_size + (uint64) needle.length - 1;
				uint64 remaining = heap.size - offset;
				if (want > remaining)
					want = remaining;
				var data = process_memory.read (heap.base_address + offset, (int) want);
				int pos = 0;
				while (pos <= data.length - needle.length) {
					int index = find_bytes_from (data, needle, pos);
					if (index == -1)
						break;
					uint64 slot = heap.base_address + offset + (uint64) index;
					if (slot + 16 <= heap.base_address + heap.size) {
						var entry_bytes = process_memory.read (slot + 8, 8);
						uint64 entry = decode_pointer (entry_bytes, 0);
						if (is_executable_address (entry, maps))
							return slot;
					}
					pos = index + 1;
				}
				offset += chunk_size;
			}
			return 0;
		}

		private static int find_bytes_from (uint8[] haystack, uint8[] needle, int start) {
			for (int i = start; i <= haystack.length - needle.length; i++) {
				bool match = true;
				for (int j = 0; j != needle.length; j++) {
					if (haystack[i + j] != needle[j]) {
						match = false;
						break;
					}
				}
				if (match)
					return i;
			}
			return -1;
		}

		private static uint64 decode_pointer (uint8[] data, int offset) {
			uint64 value = 0;
			for (int i = 0; i != 8; i++)
				value |= ((uint64) data[offset + i]) << (i * 8);
			return value;
		}

		private static bool is_executable_address (uint64 address, Gee.List<ZMapEntry> maps) {
			foreach (var m in maps) {
				if (m.executable && address >= m.start && address < m.end)
					return true;
			}
			return false;
		}

		private static int find_bytes (uint8[] haystack, uint8[] needle) {
			if (needle.length == 0 || haystack.length < needle.length)
				return -1;
			for (int i = 0; i <= haystack.length - needle.length; i++) {
				bool match = true;
				for (int j = 0; j != needle.length; j++) {
					if (haystack[i + j] != needle[j]) {
						match = false;
						break;
					}
				}
				if (match)
					return i;
			}
			return -1;
		}

		private class ProcessMemory : Object {
			private int fd = -1;

			public ProcessMemory (uint pid) throws Error {
				fd = Posix.open ("/proc/%u/mem".printf (pid), Posix.O_RDWR);
				if (fd == -1)
					throw new Error.PERMISSION_DENIED ("%s", strerror (errno));
			}

			~ProcessMemory () {
				if (fd != -1)
					Posix.close (fd);
			}

			public uint8[] read (uint64 offset, uint64 size) throws Error {
				var result = new uint8[(int) size];
				if (Posix.lseek (fd, (long) offset, 0) == -1)
					throw new Error.INVALID_ARGUMENT ("%s", strerror (errno));
				size_t done = 0;
				while (done != result.length) {
					var n = Posix.read (fd, result[done:result.length], result.length - done);
					if (n <= 0)
						throw new Error.INVALID_ARGUMENT ("Short read at 0x%llx", offset + done);
					done += n;
				}
				return result;
			}

			public void write (uint64 offset, uint8[] data) throws Error {
				if (Posix.lseek (fd, (long) offset, 0) == -1)
					throw new Error.INVALID_ARGUMENT ("%s", strerror (errno));
				size_t done = 0;
				while (done != data.length) {
					var n = Posix.write (fd, data[done:data.length], data.length - done);
					if (n <= 0)
						throw new Error.INVALID_ARGUMENT ("Short write at 0x%llx", offset + done);
					done += n;
				}
			}

			public void close () {
				if (fd != -1) {
					Posix.close (fd);
					fd = -1;
				}
			}
		}

		private static ProcessMemory open_process_memory (uint pid) throws Error {
			return new ProcessMemory (pid);
		}

		public static async void wait_until_stopped (uint pid, Cancellable? cancellable) throws Error, IOError {
			var main_context = MainContext.get_thread_default ();

			bool timed_out = false;
			var timeout_source = new TimeoutSource.seconds (5);
			timeout_source.set_callback (() => {
				timed_out = true;
				return Source.REMOVE;
			});
			timeout_source.attach (main_context);

			uint[] delays = { 0, 1, 2, 5, 10, 20, 50, 250 };

			try {
				for (uint i = 0; !timed_out && !cancellable.set_error_if_cancelled (); i++) {
					if (is_process_stopped (pid))
						break;

					uint delay_ms = (i < delays.length) ? delays[i] : delays[delays.length - 1];

					var delay_source = new TimeoutSource (delay_ms);
					delay_source.set_callback (wait_until_stopped.callback);
					delay_source.attach (main_context);

					var cancel_source = new CancellableSource (cancellable);
					cancel_source.set_callback (wait_until_stopped.callback);
					cancel_source.attach (main_context);

					yield;

					cancel_source.destroy ();
					delay_source.destroy ();
				}
			} finally {
				timeout_source.destroy ();
			}

			if (timed_out)
				throw new Error.TIMED_OUT ("Unexpectedly timed out while waiting for process with PID %u to stop", pid);
		}

		public static bool is_process_stopped (uint pid) throws Error {
			string contents;
			size_t length;
			try {
				FileUtils.get_contents ("/proc/%u/stat".printf (pid), out contents, out length);
			} catch (FileError e) {
				throw new Error.PROCESS_NOT_FOUND ("%s", e.message);
			}

			int rparen = contents.last_index_of (")");
			if (rparen == -1 || rparen + 2 >= contents.length)
				return false;
			char state = contents.get (rparen + 2);
			return state == 'T';
		}

		private class ZymbiotePatches {
			private Gee.List<Entry> entries = new Gee.ArrayList<Entry> ();

			private class Entry {
				public uint64 address;
				public uint8[] original;
			}

			public void apply (uint8[] patch, ProcessMemory fd, uint64 address, uint8[]? original = null) {
				uint8[] old;
				if (original != null)
					old = original;
				else
					old = fd.read (address, patch.length);
				fd.write (address, patch);
				entries.add (new Entry () {
					address = address,
					original = old,
				});
			}

			public void revert (ProcessMemory fd) {
				foreach (var e in entries)
					fd.write (e.address, e.original);
			}
		}

		private class ZymbioteConnection : Object {
			public ZymbiotePatches? patches_to_revert = null;

			private UnixConnection connection;
			private DataInputStream input;
			private Hello? hello = null;

			public ZymbioteConnection (UnixConnection conn) {
				connection = conn;
				input = new DataInputStream (conn.get_input_stream ());
				input.byte_order = HOST_ENDIAN;
			}

			public async Hello read_hello (Cancellable? cancellable) throws Error, IOError {
				var header = yield input.read_bytes_async (12, Priority.DEFAULT, cancellable);
				if (header.get_size () != 12)
					throw new Error.TRANSPORT ("Invalid zymbiote hello");

				unowned uint8[] h = header.get_data ();
				uint32 pid = read_u32 (h, 0);
				uint32 ppid = read_u32 (h, 4);
				uint32 package_name_len = read_u32 (h, 8);

				var name_bytes = yield input.read_bytes_async (package_name_len, Priority.DEFAULT, cancellable);
				unowned uint8[] nb = name_bytes.get_data ();
				var sb = new StringBuilder ();
				for (uint i = 0; i != package_name_len; i++)
					sb.append_c ((char) nb[i]);

				hello = new Hello () {
					pid = pid,
					ppid = ppid,
					package_name = sb.str,
				};
				return hello;
			}

			public class Hello {
				public uint pid;
				public uint ppid;
				public string package_name;
			}

			public async void resume (Cancellable? cancellable) throws Error, IOError {
				try {
					diag ("resume: ack pid=" + (hello != null ? hello.pid.to_string () : "?"));
					uint8 ack[1] = { 0x42 };
					yield connection.get_output_stream ().write_async (ack, Priority.DEFAULT, cancellable);

					uint8 bye[1];
					yield input.read_async (bye, Priority.DEFAULT, cancellable);
				} catch (GLib.Error e) {
					throw new Error.TRANSPORT ("%s", e.message);
				}

				var h = hello;
				if (h == null)
					throw new Error.TRANSPORT ("Zymbiote hello missing");

				yield wait_until_stopped (h.pid, cancellable);

				if (patches_to_revert != null)
					patches_to_revert.revert (open_process_memory (h.pid));

				Posix.kill ((Posix.pid_t) h.pid, Posix.Signal.CONT);
			}

			private static uint32 read_u32 (uint8[] data, int offset) {
				return (uint32) data[offset] |
					((uint32) data[offset + 1] << 8) |
					((uint32) data[offset + 2] << 16) |
					((uint32) data[offset + 3] << 24);
			}
		}

		private static bool process_has_pid (string process_name, uint pid) {
			try {
				string[] argv = { "/system/bin/pidof", process_name };
				string output;
				string errors;
				int status;
				GLib.Process.spawn_sync (null, argv, null, 0, null, out output, out errors, out status);
				foreach (var part in output.strip ().split (" ")) {
					if (part.length == 0)
						continue;
					if (uint.parse (part) == pid)
						return true;
				}
			} catch (GLib.Error e) {
				diag ("pidof error: " + e.message);
			}
			return false;
		}

		private async void handle_zymbiote_connections (Socket server_socket) {
			var listener = new SocketListener ();
			try {
				listener.add_socket (server_socket, null);
				diag ("accept: listening");

				while (true) {
					var raw_connection = (UnixConnection) yield listener.accept_async (io_cancellable);
					diag ("accept: got connection");
					var connection = new ZymbioteConnection (raw_connection);
					handle_zymbiote_connection.begin (connection);
				}
			} catch (GLib.Error e) {
				diag ("accept: error " + e.message);
			} finally {
				listener.close ();
			}
		}

		private async void handle_zymbiote_connection (ZymbioteConnection connection) {
			try {
				diag ("hello: reading");
				var hello = yield connection.read_hello (io_cancellable);
				diag ("hello: pid=%u ppid=%u pkg=%s".printf (hello.pid, hello.ppid, hello.package_name));

				connection.patches_to_revert = zymbiote_patches[hello.ppid];

				bool needs_resume = false;

				__PROC_PROMISE__<uint> spawn_request;
				bool matched = spawn_requests.unset (hello.package_name, out spawn_request);
				if (!matched) {
					foreach (var process_name in spawn_requests.keys.to_array ()) {
						if (process_has_pid (process_name, hello.pid)) {
							diag ("hello: pid match %s -> %s".printf (hello.package_name, process_name));
							spawn_requests.unset (process_name, out spawn_request);
							matched = true;
							break;
						}
					}
				}
				if (matched) {
					spawn_request.resolve (hello.pid);
					needs_resume = true;
				} else if (spawn_gating_enabled) {
					var spawn_info = HostSpawnInfo (hello.pid, hello.package_name);
					pending_spawn[hello.pid] = spawn_info;
					spawn_added (spawn_info);
					needs_resume = true;
				}

				if (needs_resume)
					zymbiote_connections[hello.pid] = connection;
				else
					connection.resume.begin (io_cancellable);
			} catch (GLib.Error e) {
				diag ("hello: error " + e.message);
			}
		}
	}
