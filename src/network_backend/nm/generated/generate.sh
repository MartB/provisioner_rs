#!/bin/sh -e
# cargo install --git https://github.com/diwic/dbus-rs --force  dbus-codegen

# NM and Device
cat networkmanager.xml | dbus-codegen-rust -i org.freedesktop. -c nonblock -m None  -f NetworkManager -o networkmanager.rs
cat device.xml | dbus-codegen-rust -i org.freedesktop.NetworkManager. -c nonblock -m None  -f Device, -o device.rs
cat device_wireless.xml | dbus-codegen-rust -i org.freedesktop.NetworkManager. -c nonblock -m None  -f Device.Wireless, -o device_wireless.rs

# Connections and Connection
cat connections.xml | dbus-codegen-rust -i org.freedesktop.NetworkManager. -c nonblock -m None  -f Settings, -o connections.rs
cat connection_nm.xml | dbus-codegen-rust -i org.freedesktop.NetworkManager.Settings. -c nonblock -m None  -f Connection, -o connection_nm.rs
cat connection_active.xml | dbus-codegen-rust -i org.freedesktop.NetworkManager. -c nonblock -m None  -f Connection.Active, -o connection_active.rs

# Access Points
cat access_point.xml | dbus-codegen-rust -i org.freedesktop.NetworkManager. -c nonblock -m None -f AccessPoint, -o access_point.rs
