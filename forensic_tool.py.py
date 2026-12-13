#!/usr/bin/env python
# coding: utf-8

# In[1]:


import hashlib
import os

class ForensicToolkit:
    def __init__(self):
        print("--- Welcome to Zainab's Digital Forensics Toolkit ---")

    def calculate_hash(self, filepath):
        """Calculates SHA-256 hash of a file to ensure integrity"""
        print(f"\n[*] Calculating SHA-256 Hash for: {filepath}")
        if not os.path.exists(filepath):
            print("[!] Error: File not found.")
            return
        
        sha256_hash = hashlib.sha256()
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        print(f"[+] Hash: {sha256_hash.hexdigest()}")

    def carve_jpeg(self, disk_image_path, output_name):
        """Bifragment Gap Carving for JPEGs (From Assignment 3)"""
        print(f"\n[*] Starting File Carving on: {disk_image_path}")
        JPEG_HEADER = b'\xFF\xD8'
        JPEG_FOOTER = b'\xFF\xD9'
        
        try:
            with open(disk_image_path, 'rb') as f:
                data = f.read()
            
            headers = []
            start = 0
            while True:
                pos = data.find(JPEG_HEADER, start)
                if pos == -1: break
                headers.append(pos)
                start = pos + 1

            footers = []
            start = 0
            while True:
                pos = data.find(JPEG_FOOTER, start)
                if pos == -1: break
                footers.append(pos)
                start = pos + 1

            if headers and footers:
                # Simple carving (Header to Footer)
                recovered = data[headers[0]:footers[-1] + 2]
                with open(output_name, 'wb') as out:
                    out.write(recovered)
                print(f"[+] Success! File recovered and saved as: {output_name}")
            else:
                print("[-] No JPEG signatures found.")
        except Exception as e:
            print(f"[!] Error: {e}")

    def analyze_log(self, log_path, keyword):
        """Searches for a keyword in a log file"""
        print(f"\n[*] Analyzing Log: {log_path} for keyword: '{keyword}'")
        try:
            with open(log_path, 'r') as f:
                lines = f.readlines()
            
            found = False
            for line_num, line in enumerate(lines, 1):
                if keyword.lower() in line.lower():
                    print(f"  Line {line_num}: {line.strip()}")
                    found = True
            
            if not found:
                print(f"[-] Keyword '{keyword}' not found.")
        except Exception as e:
            print(f"[!] Error: {e}")

# ==========================================
# TESTING THE SOFTWARE
# ==========================================
if __name__ == "__main__":
    tool = ForensicToolkit()

    # 1. Test Hash Calculator (Make a dummy file first)
    with open("test_evidence.txt", "w") as f:
        f.write("This is secret evidence data.")
    tool.calculate_hash("test_evidence.txt")

    # 2. Test Log Analyzer
    with open("test_log.txt", "w") as f:
        f.write("09:00 User login\n09:05 WARNING: Unauthorized access\n09:10 User logout")
    tool.analyze_log("test_log.txt", "WARNING")

    # 3. Test File Carver (Create a dummy image with a fake JPEG inside)
    with open("dummy_disk.img", "wb") as f:
        f.write(b'\x00' * 100)       # Random disk data
        f.write(b'\xFF\xD8')         # JPEG Header
        f.write(b'\xAA' * 500)       # Image Data
        f.write(b'\xFF\xD9')         # JPEG Footer
    tool.carve_jpeg("dummy_disk.img", "recovered_image.jpg")


# In[ ]:




