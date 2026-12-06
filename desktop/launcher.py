"""Experimental desktop delivery launcher. Runs only a user-selected trusted FluxByte CLI."""
import os
import pathlib
import subprocess
import queue
import threading

FIELDS = (
    ("binary", "Trusted FluxByte executable"), ("manifest", "Signed manifest"),
    ("signature", "Signature (hex)"), ("key", "Trusted publisher public key (hex)"),
    ("package", "Expected package"), ("version", "Minimum version"),
    ("cache", "Private existing cache directory"), ("budget", "Missing-byte allowance"),
    ("approval", "Local independent-content approval JSON"),
    ("origins", "Approved HTTPS origins (one per line)"),
)

def command(values, selection):
    if selection not in ("startup", "all"):
        raise ValueError("Invalid selection")
    binary = pathlib.Path(values["binary"])
    manifest = pathlib.Path(values["manifest"])
    cache = pathlib.Path(values["cache"])
    if not binary.is_absolute() or binary.name.lower() not in ("fluxbyte", "fluxbyte.exe") or not binary.is_file():
        raise ValueError("Select an absolute path to a trusted FluxByte executable")
    if not manifest.is_file() or not cache.is_dir():
        raise ValueError("Select an existing manifest and private cache")
    for name, size in (("signature", 128), ("key", 64)):
        value = values[name]
        if len(value) != size or any(c not in "0123456789abcdefABCDEF" for c in value):
            raise ValueError("Invalid " + name)
    if not 1 <= len(values["package"].encode("utf-8")) <= 128:
        raise ValueError("Invalid package")
    for name in ("version", "budget"):
        v = values[name]
        if not v.isascii() or not v.isdecimal() or not 0 <= int(v) <= 2**64-1:
            raise ValueError("Invalid " + name)
    origins = [s.strip() for s in values["origins"].splitlines() if s.strip()]
    if len(origins) > 16 or any(not s.startswith("https://") for s in origins):
        raise ValueError("Use at most 16 explicit HTTPS origins")
    return [str(binary), selection, str(manifest.resolve()), values["signature"], values["key"],
            values["package"], values["version"], str(cache.resolve()), values["budget"], *origins]

class Launcher:
    def __init__(self, root):
        self.root = root
        self.proc = None
        self.events = queue.Queue(maxsize=128)
        self.vars = {}
        root.title("FluxByte | Progressive delivery")
        root.minsize(760, 570)
        panel = ttk.Frame(root, padding=16)
        panel.pack(fill="both", expand=True)
        panel.columnconfigure(1, weight=1)
        ttk.Label(panel, text="FluxByte — verified progressive delivery", font=("TkDefaultFont", 16, "bold")).grid(row=0, column=0, columnspan=3, sticky="w", pady=(0,10))
        ttk.Label(panel, text="Independent authorized content only. Store games and anti-cheat integrations are disabled.").grid(row=1, column=0, columnspan=3, sticky="w")
        for i, (name, label) in enumerate(FIELDS, 2):
            ttk.Label(panel, text=label).grid(row=i, column=0, sticky="w", pady=3)
            if name == "origins":
                self.origins = tk.Text(panel, height=3, width=35)
                self.origins.grid(row=i, column=1, sticky="ew")
            else:
                var = tk.StringVar(value="1" if name == "version" else "")
                self.vars[name] = var
                ttk.Entry(panel, textvariable=var).grid(row=i, column=1, sticky="ew", padx=5)
                if name in ("binary", "manifest", "cache", "approval"):
                    ttk.Button(panel, text="Browse", command=lambda n=name: self.browse(n)).grid(row=i, column=2)
        self.authorized = tk.BooleanVar()
        ttk.Checkbutton(panel, text="I verified independent distribution rights and the selected executable and publisher.", variable=self.authorized).grid(row=12, column=0, columnspan=3, sticky="w")
        controls = ttk.Frame(panel)
        controls.grid(row=13, column=0, columnspan=3, sticky="ew", pady=8)
        self.buttons = [ttk.Button(controls, text=label, command=lambda s=sel: self.run(s))
                        for sel, label in (("startup", "Prepare startup"), ("all", "Complete download"))]
        for button in self.buttons: button.pack(side="left", padx=3)
        ttk.Button(controls, text="Cancel", command=self.cancel).pack(side="left", padx=3)
        self.status = tk.StringVar(value="Idle")
        ttk.Label(controls, textvariable=self.status).pack(side="right")
        self.log = tk.Text(panel, height=10, state="disabled", wrap="word")
        self.log.grid(row=14, column=0, columnspan=3, sticky="nsew")
        panel.rowconfigure(14, weight=1)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.poll)

    def browse(self, name):
        value = filedialog.askdirectory() if name == "cache" else filedialog.askopenfilename()
        if value: self.vars[name].set(value)

    def run(self, selection):
        if self.proc is not None: return
        if not self.authorized.get():
            messagebox.showerror("Authorization required", "Confirm the trust and authorization statement.")
            return
        try:
            values = {k: v.get() for k, v in self.vars.items()}
            values["origins"] = self.origins.get("1.0", "end")
            args = command(values, selection)
            approval = pathlib.Path(values['approval'])
            if not approval.is_absolute() or not approval.is_file() or approval.is_symlink():
                raise ValueError('Choose an absolute path to a reviewed local approval file')
            child_env = dict(os.environ, FLUXBYTE_APPROVAL=str(approval))
            self.proc = subprocess.Popen(args, shell=False, env=child_env, stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        except (OSError, ValueError) as e:
            messagebox.showerror("Unable to start", str(e))
            return
        for button in self.buttons: button.configure(state="disabled")
        self.status.set("Verifying and downloading")
        threading.Thread(target=self.collect, args=(self.proc,), daemon=True).start()

    def collect(self, proc):
        with proc.stdout:
            while True:
                line = proc.stdout.readline(4096)
                if not line: break
                self.events.put(("log", line))
        self.events.put(("done", proc.wait()))

    def poll(self):
        for _ in range(64):
            try: kind, value = self.events.get_nowait()
            except queue.Empty: break
            if kind == "log":
                self.log.configure(state="normal")
                self.log.insert("end", value)
                if int(self.log.index("end-1c").split(".")[0]) > 1000:
                    self.log.delete("1.0", "200.0")
                self.log.see("end")
                self.log.configure(state="disabled")
            else:
                self.proc = None
                self.status.set("Delivery verified" if value == 0 else f"Stopped / failed ({value})")
                for button in self.buttons: button.configure(state="normal")
        self.root.after(100, self.poll)

    def cancel(self):
        if self.proc is not None and self.proc.poll() is None:
            try: self.proc.terminate()
            except ProcessLookupError: pass
            self.status.set("Stopping")

    def close(self):
        if self.proc is not None:
            self.cancel()
            self.root.after(200, self.close)
        else:
            self.root.destroy()

if __name__ == "__main__":
    import tkinter as tk
    from tkinter import ttk, filedialog, messagebox
    root = tk.Tk()
    Launcher(root)
    root.mainloop()
