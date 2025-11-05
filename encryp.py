"""
Advanced Cipher - GUI customtkinter + CLI + Enkripsi File
Penulis : Adam Mubarok  
NIM     : 312310301  
UTS     : Program Enkripsi dan Dekripsi 'Kriptografi'

Cara Penggunaan:
    # GUI (default)
    python encryp.py

    # Contoh penggunaan CLI:
    python encryp.py --encrypt-text "Halo Dunia" --shift 3 --xor-key "kunci123" --mode caesar->xor->b64  
    python encryp.py --decrypt-text "ADV1|..." --shift 3 --xor-key "kunci123" --mode caesar->xor->b64  

    python encryp.py --encrypt-file path/to/file.pdf --xor-key "kunci123"  
    python encryp.py --decrypt-file path/to/file.enc --xor-key "kunci123"

Persyaratan:
    pip install customtkinter pillow

Catatan:
    - Untuk enkripsi teks, kita mendukung urutan proses seperti "caesar->xor->b64".  
    - Untuk enkripsi file, digunakan metode: header + XOR pada byte mentah + pengemasan base64 (tanpa Caesar).  
    - Format header digunakan untuk membedakan antara data TEKS dan FILE."""

import argparse
import os
import base64
import hashlib
import sqlite3
import time
import sys

# GUI imports (customtkinter)
try:
    import customtkinter as ctk
    CTK_AVAILABLE = True
except Exception:
    CTK_AVAILABLE = False

# Opsi untuk menampilkan gambar
try:
    from PIL import Image, ImageTk
    PIL_AVAILABLE = True
except Exception:
    PIL_AVAILABLE = False

# Untuk dialog file di GUI, kita hanya akan mengimpor bagian tkinter jika GUI digunakan
import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

# ---------------------------
# konstanta
# ---------------------------
APP_DB = "cipher_history.db"
HEADER_PREFIX = "ADV1|"  # version header

# ---------------------------
# Utilitas (fungsi pendukung)
# ---------------------------
def init_db():
    conn = sqlite3.connect(APP_DB)
    cur = conn.cursor()
    cur.execute("""
       CREATE TABLE IF NOT EXISTS history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,   -- ID unik otomatis
        ts TEXT,                                -- Waktu (timestamp)
        action TEXT,                            -- Aksi (misalnya: enkripsi/dekripsi)
        desc TEXT                               -- Deskripsi aktivitas
    );
    """)
    conn.commit()
    conn.close()

def log_history(action, desc):
    #simpan ke databse sqlite
    conn = sqlite3.connect(APP_DB)
    cur = conn.cursor()
    cur.execute("INSERT INTO history (ts, action, desc) VALUES (?, ?, ?)",
                (time.strftime("%Y-%m-%d %H:%M:%S"), action, desc[:300]))
    conn.commit()
    conn.close()

    #simpan juga log harian
    from datetime import datetime
    import os

    log_dir = "logs"
    os.makedirs(log_dir, exist_ok=True) #buat folder log jika belum ada

    #buat nama file log sesuai tanggal
    today = datetime.now().strftime("%Y-%m-%d")
    log_file = os.path.join(log_dir, f"log_{today}.txt")

    #tambahkan pembuka log harian kalau file baru dibuat
    if not os.path.exists(log_file):
        with open(log_file, "w", encoding="utf-8") as f:
            f.write(f"=== Log Aktivitas Harian - {today} ====\n")

    #tambahkan baris log baru
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(log_file, "a", encoding="utf-8") as f:
        f.write(f"{timestamp} | {action} | {desc}\n")

def sha256_hex(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()

# ---------------------------
# cipher inti
# ---------------------------
def caesar(text: str, shift: int) -> str:
    out = []
    for ch in text:
        if ch.isupper():
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        elif ch.islower():
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        else:
            out.append(ch)
    return ''.join(out)

def xor_bytes(data: bytes, key: str) -> bytes:
    if key == "" or key is None:
        return data
    kb = key.encode('utf-8')
    out = bytearray()
    for i, b in enumerate(data):
        out.append(b ^ kb[i % len(kb)])
    return bytes(out)

def xor_str_via_latin1(s: str, key: str) -> str:
    # digunakan ketika kita memiliki str yang dikodekan 'latin-1' yang mewakili byte mentah
    b = s.encode('latin-1')
    rb = xor_bytes(b, key)
    return rb.decode('latin-1')

# ---------------------------
# alur teks (string)
# ---------------------------
def encrypt_text_pipeline(plaintext: str, shift: int, xor_key: str, mode: str="caesar->xor->b64") -> str:
    """
    Menghasilkan string yang dibungkus: HEADER + base_payload
    langkah mendukung 'caesar', 'xor', 'b64'
    Kami menyertakan checksum dari plaintext asli sebagai pemeriksaan integritas dalam payload sebagai: checksum::plaintext
    """
    checksum = sha256_hex(plaintext.encode('utf-8'))
    payload = checksum + "::" + plaintext  # teks
    result = payload  # sebagai str
    for step in mode.split("->"):
        step = step.strip().lower()
        if step == "caesar":
            result = caesar(result, shift)
        elif step == "xor":
            # konversi string->bytes melalui utf-8 lalu xor -> pertahankan hasilnya sebagai latin-1 str
            result = xor_str_via_latin1(result, xor_key)
        elif step in ("b64", "base64"):
            # hasilnya mungkin berisi karakter latin-1 yang mewakili byte; ubah ke byte lalu b64
            if isinstance(result, str):
                result_bytes = result.encode('latin-1')
            else:
                result_bytes = result
            result = base64.b64encode(result_bytes).decode('ascii')
        else:
            # lewati token yang tidak dikenal
            pass
    return HEADER_PREFIX + "TEXT|" + result

def decrypt_text_pipeline(ciphertext: str, shift: int, xor_key: str, mode: str="caesar->xor->b64") -> str:
    if not ciphertext.startswith(HEADER_PREFIX + "TEXT|"):
        raise ValueError("Header TEXT tidak ditemukan.")
    payload = ciphertext.split(HEADER_PREFIX + "TEXT|", 1)[1]
    steps = [s.strip().lower() for s in mode.split("->")]
    for step in reversed(steps):
        if step in ("b64", "base64"):
            try:
                decoded = base64.b64decode(payload)
                payload = decoded.decode('latin-1')
            except Exception as e:
                raise ValueError("Base64 decode gagal: " + str(e))
        elif step == "xor":
            payload = xor_str_via_latin1(payload, xor_key)
        elif step == "caesar":
            payload = caesar(payload, -shift)
        else:
            pass
    if "::" not in payload:
        raise ValueError("Payload format tidak valid (checksum tidak ditemukan).")
    checksum, plain = payload.split("::", 1)
    if sha256_hex(plain.encode('utf-8')) != checksum:
        raise ValueError("Checksum mismatch — data mungkin rusak atau kunci salah.")
    return plain

# ---------------------------
# alur berkas (bytes)
# ---------------------------
def encrypt_file_bytes(filepath: str, xor_key: str, chunk_size: int=1048576) -> bytes:
    """
    Enkripsi byte berkas:
    - Baca byte berkas
    - Hitung checksum byte asli (sha256 hex)
    - Buat header: HEADER|FILE|<checksum_hex>|<namaberkas>| lalu base64 dari (byte yang di-XOR)
    Kembalikan byte UTF-8 (string) yang siap disimpan ke berkas '.enc'.
    """
    filename = os.path.basename(filepath)
    with open(filepath, "rb") as f:
        data = f.read()
    checksum = sha256_hex(data)
    # XOR bytes dengan kunci
    encrypted = xor_bytes(data, xor_key)  # bytes
    b64 = base64.b64encode(encrypted).decode('ascii')
    header = HEADER_PREFIX + "FILE|" + checksum + "|" + filename + "|"
    final = header + b64
    return final.encode('utf-8')

def decrypt_file_bytes(enc_text: str, xor_key: str, out_dir: str | None = None) -> tuple[bytes, str]:
    """
    Input: enc_text (string UTF-8) dibaca dari berkas .enc.
    Mengembalikan: tuple (byte_asli, nama_berkas_asli)
    Menimbulkan ValueError jika gagal.
    """
    if not enc_text.startswith(HEADER_PREFIX + "FILE|"):
        raise ValueError("Header FILE tidak ditemukan.")
    body = enc_text.split(HEADER_PREFIX + "FILE|", 1)[1]
    # parse checksum|filename|base64
    parts = body.split("|", 2)
    if len(parts) < 3:
        raise ValueError("Format file terenkripsi tidak valid.")
    checksum_hex, filename, b64payload = parts[0], parts[1], parts[2]
    try:
        encrypted = base64.b64decode(b64payload)
    except Exception as e:
        raise ValueError("Base64 decode gagal: " + str(e))
    # XOR back
    orig = xor_bytes(encrypted, xor_key)
    # verify checksum
    if sha256_hex(orig) != checksum_hex:
        raise ValueError("Checksum mismatch — kemungkinan kunci salah atau file rusak.")
    return orig, filename

# ---------------------------
# CLI interface
# ---------------------------
def cli_main():
    parser = argparse.ArgumentParser(description="Advanced Cipher - CLI (text & file encryption)")
    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument("--encrypt-text", help="Teks untuk dienkripsi (jgn gunakan bersamaan dengan --encrypt-file).")
    group.add_argument("--decrypt-text", help="Teks terenkripsi untuk didekripsi (header ADV1|TEXT|...).")
    group.add_argument("--encrypt-file", help="Path file untuk dienkripsi (akan menghasilkan .enc file).")
    group.add_argument("--decrypt-file", help="Path file .enc untuk didekripsi.")
    parser.add_argument("--shift", type=int, default=0, help="Shift untuk Caesar (text pipeline).")
    parser.add_argument("--xor-key", default="", help="XOR key (string).")
    parser.add_argument("--mode", default="caesar->xor->b64", help="Pipeline mode for text (e.g. 'caesar->xor->b64').")
    parser.add_argument("--out", help="Output path (opsional).")
    args = parser.parse_args()

    init_db()

    if args.encrypt_text:
        out = encrypt_text_pipeline(args.encrypt_text, args.shift, args.xor_key, mode=args.mode)
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(out)
            print(f"Disimpan ke: {args.out}")
        else:
            print(out)
        log_history("encrypt_text", f"mode={args.mode} shift={args.shift} len={len(args.encrypt_text)}")
        return

    if args.decrypt_text:
        try:
            plain = decrypt_text_pipeline(args.decrypt_text, args.shift, args.xor_key, mode=args.mode)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as f:
                    f.write(plain)
                print(f"Disimpan ke: {args.out}")
            else:
                print(plain)
            log_history("decrypt_text", f"mode={args.mode} shift={args.shift} len={len(plain)}")
        except Exception as e:
            print("Gagal dekripsi:", e)
        return

    if args.encrypt_file:
        inp = args.encrypt_file
        if not os.path.exists(inp):
            print("File tidak ditemukan:", inp); return
        try:
            data = encrypt_file_bytes(inp, args.xor_key)
            # file keluar default: <orig>.enc atau jalur yang disediakan
            out_path = args.out or (inp + ".enc")
            with open(out_path, "wb") as f:
                f.write(data)
            print("File terenkripsi:", out_path)
            log_history("encrypt_file", f"{inp} -> {out_path}")
        except Exception as e:
            print("Gagal enkripsi file:", e)
        return

    if args.decrypt_file:
        inp = args.decrypt_file
        if not os.path.exists(inp):
            print("File .enc tidak ditemukan:", inp); return
        try:
            with open(inp, "r", encoding="utf-8") as f:
                enc_text = f.read()
            orig_bytes, orig_name = decrypt_file_bytes(enc_text, args.xor_key)
            out_path = args.out or os.path.join(os.path.dirname(inp) or ".", ("dec_" + orig_name))
            with open(out_path, "wb") as f:
                f.write(orig_bytes)
            print("File didekripsi dan disimpan ke:", out_path)
            log_history("decrypt_file", f"{inp} -> {out_path}")
        except Exception as e:
            print("Gagal dekripsi file:", e)
        return

    # tanpa argumen => luncurkan GUI
    launch_gui()

# ---------------------------
# GUI (customtkinter)
# ---------------------------
def launch_gui():
    if not CTK_AVAILABLE:
        # pesan ramah: customtkinter tidak terpasang
        tk.Tk().withdraw()
        messagebox.showerror("Dependency Missing",
                             "Module 'customtkinter' tidak ditemukan.\nJalankan:\n\npip install customtkinter pillow\n\nlalu jalankan kembali aplikasi.")
        return

    init_db()

    ctk.set_appearance_mode("System")
    ctk.set_default_color_theme("blue")

    root = ctk.CTk()
    root.geometry("850x670") #default custom
    #root.state("zoomed") #jika fullscreen
    #root.eval('tk::PlaceWindow . center') #jika center
    #root.resizable(True, True) #jika ubah manual
    root.title("Advanced Cipher - Adam Mubarok")

    # Top
    top_frame = ctk.CTkFrame(root)
    top_frame.pack(fill="x", padx=12, pady=8)

    # ===============================
    #  Bagian Logo Aplikasi
    # ===============================
    if PIL_AVAILABLE:
        try:
            # Cek apakah file logo.png ada di folder saat ini
            logo_path = "logo.png"

            # Jika program dijalankan dari hasil build (.exe), ambil dari folder _MEIPASS
            if not os.path.exists(logo_path):
                import sys
                if hasattr(sys, "_MEIPASS"):
                    logo_path = os.path.join(sys._MEIPASS, "logo.png")

            # Jika logo ditemukan
            if os.path.exists(logo_path):
                img = Image.open(logo_path)
                logo_ctk = ctk.CTkImage(
                    light_image=img,
                    dark_image=img,
                    size=(80, 80)  # ubah ukuran di sini jika mau lebih besar/kecil
                )
                lbl_img = ctk.CTkLabel(top_frame, image=logo_ctk, text="")
                lbl_img.image = logo_ctk  # mencegah garbage collector menghapus gambar
                lbl_img.grid(row=0, column=0, rowspan=2, padx=6, pady=4)
            else:
                print("⚠️ Logo tidak ditemukan!")

        except Exception as e:
            print(f"Gagal memuat logo: {e}")



    title = ctk.CTkLabel(top_frame, text="Advanced Cipher - Enkripsi & Dekripsi", font=("Inter", 18, "bold"))
    title.grid(row=0, column=1, sticky="w")
    sub = ctk.CTkLabel(top_frame, text="Text pipeline: Caesar + XOR + Base64 | File: XOR + Base64 | SHA256 integrity", font=("Inter", 11))
    sub.grid(row=1, column=1, sticky="w")

    # Input frame
    frame = ctk.CTkFrame(root)
    frame.pack(fill="x", padx=12, pady=8)

    lbl_text = ctk.CTkLabel(frame, text="Teks / Pesan (untuk enkripsi teks):")
    lbl_text.grid(row=0, column=0, sticky="w", padx=8, pady=4)
    entry_text = ctk.CTkEntry(frame, width=540)
    entry_text.grid(row=0, column=1, padx=8, pady=4, columnspan=3)

    lbl_shift = ctk.CTkLabel(frame, text="Shift (Caesar):")
    lbl_shift.grid(row=1, column=0, sticky="w", padx=8, pady=4)
    entry_shift = ctk.CTkEntry(frame, width=100)
    entry_shift.grid(row=1, column=1, sticky="w", padx=8, pady=4)

    lbl_xorkey = ctk.CTkLabel(frame, text="XOR Key (string):")
    lbl_xorkey.grid(row=1, column=2, sticky="w", padx=8, pady=4)
    entry_xorkey = ctk.CTkEntry(frame, width=240)
    entry_xorkey.grid(row=1, column=3, sticky="w", padx=8, pady=4)

    # Mode radiobuttons
    mode_var = tk.StringVar(value="caesar->xor->b64")
    modes = [
        ("Caesar -> XOR -> Base64", "caesar->xor->b64"),
        ("XOR -> Caesar -> Base64", "xor->caesar->b64"),
        ("XOR -> Base64 (text)", "xor->b64"),
        ("Caesar -> Base64 (text)", "caesar->b64"),
    ]
    col=0
    for label, val in modes:
        rb = ctk.CTkRadioButton(frame, text=label, variable=mode_var, value=val)
        rb.grid(row=2, column=col, padx=6, pady=6, sticky="w")
        col+=1

    # Buttons
    btn_frame = ctk.CTkFrame(root)
    btn_frame.pack(fill="x", padx=12, pady=6)

    def gui_encrypt_text():
        txt = entry_text.get().strip()
        if not txt:
            messagebox.showwarning("Peringatan", "Masukkan teks dahulu.")
            return
        try:
            sh = int(entry_shift.get() or 0)
        except ValueError:
            messagebox.showerror("Error", "Shift harus berupa angka.")
            return
        xk = entry_xorkey.get()
        mode = mode_var.get()
        try:
            out = encrypt_text_pipeline(txt, sh, xk, mode=mode)
            output.delete("1.0", tk.END)
            output.insert(tk.END, out)
            log_history("encrypt_text_gui", f"mode={mode} len={len(txt)}")
            status_label.configure(text="Enkripsi teks selesai.")
        except Exception as e:
            messagebox.showerror("Error", f"Gagal enkripsi teks: {e}")

    def gui_decrypt_text():
        candidate = output.get("1.0", tk.END).strip()
        if not candidate:
            candidate = entry_text.get().strip()
            if not candidate:
                messagebox.showwarning("Peringatan", "Masukkan teks terenkripsi di hasil atau input.")
                return
        try:
            sh = int(entry_shift.get() or 0)
        except ValueError:
            messagebox.showerror("Error", "Shift harus angka.")
            return
        xk = entry_xorkey.get()
        mode = mode_var.get()
        try:
            plain = decrypt_text_pipeline(candidate, sh, xk, mode=mode)
            output.delete("1.0", tk.END); output.insert(tk.END, plain)
            log_history("decrypt_text_gui", f"mode={mode} len={len(plain)}")
            status_label.configure(text="Dekripsi teks selesai.")
        except Exception as e:
            messagebox.showerror("Gagal dekripsi", str(e))
            status_label.configure(text="Gagal dekripsi.")

    btn_enc_text = ctk.CTkButton(btn_frame, text="Enkripsi Teks", command=gui_encrypt_text)
    btn_enc_text.grid(row=0, column=0, padx=6, pady=6)
    btn_dec_text = ctk.CTkButton(btn_frame, text="Dekripsi Teks", command=gui_decrypt_text)
    btn_dec_text.grid(row=0, column=1, padx=6, pady=6)

    # Tindakan enkripsi file
    def gui_encrypt_file():
        path = filedialog.askopenfilename(title="Pilih file untuk dienkripsi")
        if not path:
            return
        xk = entry_xorkey.get()
        try:
            data = encrypt_file_bytes(path, xk)
            out_path = filedialog.asksaveasfilename(defaultextension=".enc",
                                                    title="Simpan file terenkripsi",
                                                    initialfile=os.path.basename(path)+".enc")
            if not out_path:
                return
            with open(out_path, "wb") as f:
                f.write(data)
            messagebox.showinfo("Sukses", f"File terenkripsi disimpan ke:\n{out_path}")
            log_history("encrypt_file_gui", f"{path} -> {out_path}")
            status_label.configure(text="File terenkripsi tersimpan.")
        except Exception as e:
            messagebox.showerror("Error", f"Gagal enkripsi file:\n{e}")
            status_label.configure(text="Gagal enkripsi file.")

    def gui_decrypt_file():
        path = filedialog.askopenfilename(title="Pilih file .enc untuk didekripsi", filetypes=[("Encrypted", "*.enc"), ("All files", "*.*")])
        if not path:
            return
        xk = entry_xorkey.get()
        try:
            with open(path, "r", encoding="utf-8") as f:
                enc_text = f.read()
            orig_bytes, orig_name = decrypt_file_bytes(enc_text, xk)
            out_path = filedialog.asksaveasfilename(initialfile=("dec_"+orig_name))
            if not out_path:
                return
            with open(out_path, "wb") as f:
                f.write(orig_bytes)
            messagebox.showinfo("Sukses", f"File didekripsi dan disimpan ke:\n{out_path}")
            log_history("decrypt_file_gui", f"{path} -> {out_path}")
            status_label.configure(text="File berhasil didekripsi.")
        except Exception as e:
            messagebox.showerror("Gagal dekripsi file", str(e))
            status_label.configure(text="Gagal dekripsi file.")

    btn_file_enc = ctk.CTkButton(btn_frame, text="Enkripsi File", command=gui_encrypt_file)
    btn_file_enc.grid(row=0, column=2, padx=6, pady=6)
    btn_file_dec = ctk.CTkButton(btn_frame, text="Dekripsi File (.enc)", command=gui_decrypt_file)
    btn_file_dec.grid(row=0, column=3, padx=6, pady=6)

    # Output area
    out_frame = ctk.CTkFrame(root)
    out_frame.pack(fill="both", expand=True, padx=12, pady=8)
    output = ScrolledText(out_frame, height=12, wrap="word", font=("Consolas", 11))
    output.pack(fill="both", expand=True)

    # Copy / clear / save
    def gui_copy():
        txt = output.get("1.0", tk.END).strip()
        if not txt:
            messagebox.showwarning("Peringatan", "Tidak ada hasil untuk disalin.")
            return
        root.clipboard_clear()
        root.clipboard_append(txt)
        messagebox.showinfo("Disalin", "Teks/hasil disalin ke clipboard.")

    def gui_clear():
        entry_text.delete(0, tk.END)
        entry_shift.delete(0, tk.END)
        entry_xorkey.delete(0, tk.END)
        output.delete("1.0", tk.END)

    def gui_save_output():
        txt = output.get("1.0", tk.END).strip()
        if not txt:
            messagebox.showwarning("Peringatan", "Tidak ada hasil untuk disimpan.")
            return
        out_path = filedialog.asksaveasfilename(defaultextension=".txt")
        if not out_path: return
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(txt)
        messagebox.showinfo("Sukses", f"Hasil disimpan ke:\n{out_path}")

    ctl_frame = ctk.CTkFrame(root)
    ctl_frame.pack(fill="x", padx=12, pady=6)
    ctk.CTkButton(ctl_frame, text="Salin Hasil", command=gui_copy).grid(row=0, column=0, padx=6)
    ctk.CTkButton(ctl_frame, text="Simpan Hasil (txt)", command=gui_save_output).grid(row=0, column=1, padx=6)
    ctk.CTkButton(ctl_frame, text="Bersihkan", command=gui_clear).grid(row=0, column=2, padx=6)
    ctk.CTkButton(ctl_frame, text="Tampilkan History", command=lambda: show_history_window(root)).grid(row=0, column=3, padx=6)

    # status bar
    status_label = ctk.CTkLabel(root, text="Ready", anchor="w")
    status_label.pack(fill="x", padx=12, pady=6)

    # ---------------------------
    # Footer Section
    # ---------------------------
    footer_frame = ctk.CTkFrame(root, corner_radius=0, fg_color="transparent")
    footer_frame.pack(side="bottom", fill="x", anchor="s")

    footer_label = ctk.CTkLabel(
        footer_frame,
        text="© 2025 All Right Reserved | Advanced Cipher v1.0 | NIM 312310301",
        font=("Inter", 11),
        text_color="#333333",
        justify="center"
    )
    footer_label.pack(pady=4)

    root.mainloop()

def show_history_window(parent):
    win = ctk.CTkToplevel(parent)
    win.title("History")
    win.geometry("700x400")
    txt = ScrolledText(win, wrap="word")
    txt.pack(fill="both", expand=True)
    conn = sqlite3.connect(APP_DB)
    cur = conn.cursor()
    cur.execute("SELECT ts, action, desc FROM history ORDER BY id DESC")
    rows = cur.fetchall()
    conn.close()
    for r in rows:
        ts, action, desc = r
        txt.insert("end", f"{ts} | {action}\n{desc}\n\n")
    txt.configure(state="disabled")

# ---------------------------
# PyInstaller helper (instructions only)
# ---------------------------
PYINSTALLER_INSTRUCTIONS = """
--- PyInstaller Build (Windows example) ---

1) Install pyinstaller:
   pip install pyinstaller

2) From project folder run:
   pyinstaller --onefile --windowed encryp.py

   - --onefile: bundle into single exe
   - --windowed: suppress console (for GUI build). Omit for CLI.

3) The exe will be in the ./dist folder.

Optional: Use a spec file to add data files (like logo.png) into the binary.
Example minimal spec snippet (save as encryp.spec):

# --- Begin spec ---
# -*- mode: python ; coding: utf-8 -*-
block_cipher = None

a = Analysis(['encryp.py.py'],
             pathex=['.'],
             binaries=[],
             datas=[('logo.png', '.')],
             hiddenimports=[],
             hookspath=[],
             runtime_hooks=[],
             excludes=[],
             win_no_prefer_redirects=False,
             win_private_assemblies=False,
             cipher=block_cipher)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='AdvancedCipher', debug=False, bootloader_ignore_signals=False, strip=False, upx=True, console=False)
coll = COLLECT(exe, a.binaries, a.zipfiles, a.datas, strip=False, upx=True, name='AdvancedCipher')
# --- End spec ---

Then build:
   pyinstaller advanced_cipher_final.spec

Note: If you want CLI exe with console use: pyinstaller --onefile encryp.py

"""

# ---------------------------
# Main entrypoint
# ---------------------------
if __name__ == "__main__":
    # If user asked for --help or other args, use CLI; otherwise, if no args, launch GUI by default.
    if len(sys.argv) > 1:
        cli_main()
    else:
        launch_gui()