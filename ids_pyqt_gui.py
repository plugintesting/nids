# ids_pyqt_gui.py

import sys
import argparse
import configparser
import logging
from collections import defaultdict
import subprocess
import re

from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, 
                             QPushButton, QTextEdit, QLabel)
from PyQt6.QtCore import QObject, QThread, pyqtSignal
from scapy.all import *

# ==============================================================================
#  1. IDS Backend Logic (Now a plain Python class)
# ==============================================================================
class IDS:
    # The class now takes a simple callback function to send alerts
    def __init__(self, config, alert_callback):
        self.config = config
        self.alert_callback = alert_callback
        self.running = True
        
        # Load settings from config
        self.SQLI_PATTERNS = [re.escape(p.strip()) for p in self.config.get('SQLI', 'sqli_patterns').split(',')]
        self.SQLI_REGEX = re.compile(r"|".join(self.SQLI_PATTERNS), re.IGNORECASE)
        # ... other config loading ...

        # ... trackers ...
        self.arp_table = {}
        logging.basicConfig(filename=self.config.get('General', 'log_file'), level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')

    def start(self, interface):
        self.running = True
        self.alert_callback(f"[INFO] IDS started on interface: {interface or 'all'}.")
        logging.info(f"IDS sniffing started on interface: {interface or 'all'}.")
        sniff(prn=self.packet_callback, store=0, iface=interface, stop_filter=lambda p: not self.running)
        logging.info("IDS sniffing has stopped.")
        self.alert_callback("[INFO] IDS sniffing has stopped.")

    def stop(self):
        self.running = False

    def packet_callback(self, packet):
        # Your detection logic remains the same.
        # Just use self.alert_callback() instead of self.log_and_alert()
        if packet.haslayer(ARP) and packet[ARP].op == 2:
            ip_addr, mac_addr = packet[ARP].psrc, packet[ARP].hwsrc
            if ip_addr in self.arp_table and self.arp_table[ip_addr] != mac_addr:
                msg = f"[ALERT] ARP Spoofing Detected! IP {ip_addr} is now at MAC {mac_addr}."
                self.alert_callback(msg)
                logging.warning(msg)
            else:
                self.arp_table[ip_addr] = mac_addr
        
        # ... your other detection logic for SYN scans, SQLi, etc. ...
        # Remember to change all alert calls to self.alert_callback(message)

# ==============================================================================
#  2. Worker object to run the IDS in a separate thread
# ==============================================================================
class IDSWorker(QObject):
    alert_signal = pyqtSignal(str) # Signal to send alerts to the GUI

    def __init__(self, config, interface):
        super().__init__()
        self.config = config
        self.interface = interface
        self.ids_instance = None

    def run(self):
        """This method will be executed in the background thread."""
        self.ids_instance = IDS(self.config, self.alert_signal.emit)
        self.ids_instance.start(self.interface)
        
    def stop(self):
        if self.ids_instance:
            self.ids_instance.stop()

# ==============================================================================
#  3. GUI Frontend using PyQt6 (Manages the worker)
# ==============================================================================
class IDS_GUI(QMainWindow):
    def __init__(self, config, interface):
        super().__init__()
        self.config = config
        self.interface = interface
        self.thread = None
        self.worker = None
        self.initUI()

    def initUI(self):
        self.setWindowTitle("Sentinel IDS")
        self.setGeometry(100, 100, 800, 600)

        # Apply the custom stylesheet
        self.setStyleSheet("""
            QMainWindow { background-color: #0a0f21; }
            QLabel { color: white; font-size: 14px; font-weight: bold; }
            QTextEdit { background-color: black; color: #f0f0f0; border: 1px solid #0d3d56; font-family: Consolas, monospace; }
            QPushButton { background-color: #0d3d56; color: white; border: 1px solid #1a5f7a; padding: 8px; font-weight: bold; border-radius: 4px; }
            QPushButton:hover { background-color: #1a5f7a; }
            QPushButton:disabled { background-color: #555555; }
        """)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)

        self.start_button = QPushButton("Start IDS")
        self.start_button.clicked.connect(self.start_ids)
        layout.addWidget(self.start_button)

        self.stop_button = QPushButton("Stop IDS")
        self.stop_button.clicked.connect(self.stop_ids)
        self.stop_button.setEnabled(False)
        layout.addWidget(self.stop_button)

        layout.addWidget(QLabel("Live Alerts:"))
        self.log_display = QTextEdit()
        self.log_display.setReadOnly(True)
        layout.addWidget(self.log_display)

    def start_ids(self):
        self.thread = QThread()
        # Create a worker instance
        self.worker = IDSWorker(self.config, self.interface)
        # Move the worker to the background thread
        self.worker.moveToThread(self.thread)

        # Connect signals and slots
        self.thread.started.connect(self.worker.run)
        self.worker.alert_signal.connect(self.update_log)
        # Clean up when the thread is finished
        self.thread.finished.connect(self.thread.deleteLater)
        self.worker.alert_signal.connect(lambda msg: self.thread.isFinished() and self.stop_ids())


        self.thread.start()
        
        self.start_button.setEnabled(False)
        self.stop_button.setEnabled(True)
        self.log_display.clear()

    def stop_ids(self):
        if self.worker:
            self.worker.stop()
        if self.thread:
            self.thread.quit()
            self.thread.wait() # Wait for the thread to finish cleanly
        
        self.start_button.setEnabled(True)
        self.stop_button.setEnabled(False)

    def update_log(self, message):
        self.log_display.append(message)

    def closeEvent(self, event):
        self.stop_ids()
        event.accept()

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="A PyQt-based GUI for the Python IDS.")
    parser.add_argument("-c", "--config", default="config.ini", help="Path to config file.")
    parser.add_argument("-i", "--interface", default=None, help="Network interface to sniff on.")
    args = parser.parse_args()
    
    config = configparser.ConfigParser()
    config.read(args.config)
    
    app = QApplication(sys.argv)
    main_window = IDS_GUI(config, args.interface)
    main_window.show()
    sys.exit(app.exec())