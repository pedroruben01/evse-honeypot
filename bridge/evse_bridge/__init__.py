"""Bridge between the EVSE honeypot sensor, Snort and MISP.

Reads the sensor's JSON lines and Snort's fast alerts, turns both into one
normalised event stream, keeps running statistics for the dashboard and,
when configured, shares indicators with a MISP instance.
"""

__version__ = "0.1.0"
