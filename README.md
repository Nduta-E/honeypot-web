Web-Based Honeypot for Detecting IP Spoofing

This project is a web-based honeypot system designed to detect IP spoofing attempts by capturing network traffic, analyzing suspicious patterns, and logging potential attacks. It includes a dashboard for starting/stopping the honeypot, viewing system status, and accessing logs.

Features

Packet sniffing for suspicious traffic

IP spoofing detection

Honeypot traffic generator

Simple web dashboard (Flask + HTML/CSS/JS)

Start/stop API controls

Login-protected access

How It Works

The honeypot runs two workers:

Sniffer Worker – captures packets and detects spoofed IPs

Generator Worker – simulates vulnerable services to attract attackers

The dashboard communicates with the backend through API routes to control these workers and display status in real time.
