import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import time
import json
from monitor import TrafficMonitor
from gemini_analyzer import GeminiAnalyzer

class TrafficMonitorApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Gemini Traffic Monitor")
        self.root.geometry("1000x700")

        self.monitor = TrafficMonitor()
        self.analyzer = None
        self.monitoring = False
        self.monitor_thread = None
        self.connections = []

        self._setup_ui()

    def _setup_ui(self):
        # Top Frame: API Key and Controls
        top_frame = ttk.Frame(self.root, padding="10")
        top_frame.pack(fill=tk.X)

        ttk.Label(top_frame, text="Gemini API Key:").pack(side=tk.LEFT)
        self.api_key_var = tk.StringVar()
        self.api_key_entry = ttk.Entry(top_frame, textvariable=self.api_key_var, show="*", width=40)
        self.api_key_entry.pack(side=tk.LEFT, padx=5)

        self.start_btn = ttk.Button(top_frame, text="Start Monitoring", command=self.toggle_monitoring)
        self.start_btn.pack(side=tk.LEFT, padx=5)

        self.analyze_btn = ttk.Button(top_frame, text="Analyze with AI", command=self.analyze_traffic, state=tk.DISABLED)
        self.analyze_btn.pack(side=tk.LEFT, padx=5)

        # Middle Frame: Connection Table
        table_frame = ttk.Frame(self.root, padding="10")
        table_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("process", "pid", "dst_ip", "domain", "port", "proto", "country", "risk")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings")
        
        self.tree.heading("process", text="Process")
        self.tree.heading("pid", text="PID")
        self.tree.heading("dst_ip", text="Dest IP")
        self.tree.heading("domain", text="Domain")
        self.tree.heading("port", text="Port")
        self.tree.heading("proto", text="Proto")
        self.tree.heading("country", text="Country")
        self.tree.heading("risk", text="Local Risk")

        self.tree.column("process", width=150)
        self.tree.column("pid", width=60)
        self.tree.column("dst_ip", width=120)
        self.tree.column("domain", width=200)
        self.tree.column("port", width=60)
        self.tree.column("proto", width=60)
        self.tree.column("country", width=60)
        self.tree.column("risk", width=80)

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscroll=scrollbar.set)
        
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Bottom Frame: AI Analysis Results
        bottom_frame = ttk.LabelFrame(self.root, text="AI Analysis Results", padding="10")
        bottom_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        self.result_text = scrolledtext.ScrolledText(bottom_frame, height=10)
        self.result_text.pack(fill=tk.BOTH, expand=True)

        # Status Bar
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")
        self.status_bar = ttk.Label(self.root, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)
        self.status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    def toggle_monitoring(self):
        if not self.monitoring:
            self.monitoring = True
            self.start_btn.config(text="Stop Monitoring")
            self.analyze_btn.config(state=tk.NORMAL)
            self.monitor_thread = threading.Thread(target=self.run_monitoring, daemon=True)
            self.monitor_thread.start()
            self.status_var.set("Monitoring started...")
        else:
            self.monitoring = False
            self.start_btn.config(text="Start Monitoring")
            self.status_var.set("Monitoring stopped.")

    def run_monitoring(self):
        while self.monitoring:
            self.connections = self.monitor.get_connections()
            self.update_table()
            time.sleep(self.monitor.config.get('refresh_interval', 5))

    def update_table(self):
        # Schedule UI update on main thread
        self.root.after(0, self._refresh_tree)

    def _refresh_tree(self):
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)
        
        # Insert new items
        # Sort by risk score descending
        sorted_conns = sorted(self.connections, key=lambda x: x['risk_score_local'], reverse=True)
        
        for conn in sorted_conns:
            risk_val = conn['risk_score_local']
            # Color code risk? (Treeview tags)
            tag = "normal"
            if risk_val >= 5:
                tag = "high_risk"
            elif risk_val >= 2:
                tag = "medium_risk"

            self.tree.insert("", tk.END, values=(
                conn['process_name'],
                conn['pid'],
                conn['dst_ip'],
                conn['dst_domain'] or "",
                conn['dst_port'],
                conn['protocol'],
                conn['country'],
                risk_val
            ), tags=(tag,))
        
        self.tree.tag_configure("high_risk", background="#ffcccc")
        self.tree.tag_configure("medium_risk", background="#ffffcc")

    def analyze_traffic(self):
        api_key = self.api_key_var.get().strip()
        if not api_key:
            messagebox.showerror("Error", "Please enter a Gemini API Key.")
            return

        if not self.connections:
            messagebox.showinfo("Info", "No connections to analyze.")
            return

        self.status_var.set("Analyzing with Gemini AI... Please wait.")
        self.analyze_btn.config(state=tk.DISABLED)
        self.result_text.delete(1.0, tk.END)
        self.result_text.insert(tk.END, "Sending data to Gemini...\n")

        # Run analysis in a thread to not freeze GUI
        threading.Thread(target=self._run_analysis, args=(api_key,), daemon=True).start()

    def _run_analysis(self, api_key):
        analyzer = GeminiAnalyzer(api_key)
        
        # Send top 20 connections to avoid huge prompts
        top_conns = sorted(self.connections, key=lambda x: x['risk_score_local'], reverse=True)[:20]
        
        result = analyzer.analyze_traffic(top_conns)
        
        self.root.after(0, lambda: self._show_analysis_result(result))

    def _show_analysis_result(self, result):
        self.analyze_btn.config(state=tk.NORMAL)
        self.status_var.set("Analysis complete.")
        
        self.result_text.delete(1.0, tk.END)
        if "error" in result:
            self.result_text.insert(tk.END, f"Error: {result['error']}")
        else:
            self.result_text.insert(tk.END, f"Overall Risk: {result.get('overall_risk', 'UNKNOWN')}\n\n")
            self.result_text.insert(tk.END, f"Summary: {result.get('summary', '')}\n\n")
            self.result_text.insert(tk.END, "Suspicious Connections:\n")
            for susp in result.get('suspicious_connections', []):
                self.result_text.insert(tk.END, f"- Process: {susp.get('process_name')} (PID: {susp.get('pid')})\n")
                self.result_text.insert(tk.END, f"  Reason: {susp.get('reason')}\n")

if __name__ == "__main__":
    root = tk.Tk()
    app = TrafficMonitorApp(root)
    root.mainloop()
