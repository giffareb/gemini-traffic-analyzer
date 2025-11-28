import tkinter as tk
from gui import TrafficMonitorApp
import sys
import os

# Ensure we can import local modules even when frozen
if getattr(sys, 'frozen', False):
    application_path = sys._MEIPASS
else:
    application_path = os.path.dirname(os.path.abspath(__file__))

sys.path.append(application_path)

def main():
    try:
        root = tk.Tk()
        # Set icon if available
        # root.iconbitmap('icon.ico') 
        app = TrafficMonitorApp(root)
        root.mainloop()
    except Exception as e:
        print(f"Critical error: {e}")
        input("Press Enter to exit...")

if __name__ == "__main__":
    main()
