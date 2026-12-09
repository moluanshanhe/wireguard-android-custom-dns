/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import com.wireguard.util.NonNullForAll;

import androidx.annotation.Nullable;

/**
 * Process-wide policy describing how {@link InetEndpoint} instances turn a peer hostname into a
 * numeric address.
 * <p>
 * When a custom recursive resolver is configured, endpoint hostnames are looked up by sending a DNS
 * query straight to that server over UDP, which bypasses the Android resolver and therefore its
 * cache. This is meant for peers that point at a dynamic DNS name: every time a tunnel is brought
 * up, the current address is fetched instead of a possibly stale cached one.
 * <p>
 * The policy lives in the {@code tunnel} library so that {@link InetEndpoint} can consult it without
 * depending on the UI module. The UI primes it at startup and keeps it in sync with the settings
 * screen.
 */
@NonNullForAll
public final class DnsPolicy {
    private static volatile boolean enabled;
    @Nullable private static volatile String serverHost;
    private static volatile int serverPort = 53;

    private DnsPolicy() {
    }

    /**
     * Install a new policy.
     *
     * @param enable whether peer hostnames should be resolved through {@code server}
     * @param server numeric address of the DNS server, optionally as {@code address:port} or
     *               {@code [address]:port}; an empty value leaves the policy disabled
     * @return {@code true} if the policy is now enabled and usable
     */
    public static synchronized boolean configure(final boolean enable, @Nullable final String server) {
        enabled = false;
        serverHost = null;
        serverPort = 53;
        final int[] port = new int[1];
        final String host = parseServer(server, port);
        if (!enable || host == null)
            return false;
        serverHost = host;
        serverPort = port[0];
        enabled = true;
        return true;
    }

    /**
     * @param server candidate value as typed by the user
     * @return whether {@code server} is a numeric address this class can talk to
     */
    public static boolean isValidServer(@Nullable final String server) {
        return parseServer(server, new int[1]) != null;
    }

    public static boolean isEnabled() {
        return enabled && serverHost != null;
    }

    public static String getServerHost() {
        final String host = serverHost;
        return host == null ? "" : host;
    }

    public static int getServerPort() {
        return serverPort;
    }

    /**
     * Splits {@code value} into a numeric host and a port, leaving {@code portOut} untouched on
     * failure.
     *
     * @return the host, or {@code null} if {@code value} is not a usable server address
     */
    @Nullable
    private static String parseServer(@Nullable final String value, final int[] portOut) {
        if (value == null)
            return null;
        final String raw = value.trim();
        if (raw.isEmpty())
            return null;
        String host = raw;
        int port = 53;
        if (raw.startsWith("[")) {
            final int close = raw.indexOf(']');
            if (close < 0)
                return null;
            host = raw.substring(1, close);
            if (raw.length() > close + 1) {
                if (raw.charAt(close + 1) != ':')
                    return null;
                port = parsePort(raw.substring(close + 2));
                if (port < 0)
                    return null;
            }
        } else {
            final int firstColon = raw.indexOf(':');
            // A single colon separates host and port; several colons mean a bare IPv6 address.
            if (firstColon >= 0 && raw.indexOf(':', firstColon + 1) < 0) {
                host = raw.substring(0, firstColon);
                port = parsePort(raw.substring(firstColon + 1));
                if (port < 0)
                    return null;
            }
        }
        if (host.isEmpty())
            return null;
        try {
            InetAddresses.parse(host);
        } catch (final ParseException e) {
            return null;
        }
        portOut[0] = port;
        return host;
    }

    private static int parsePort(final String value) {
        if (value.isEmpty())
            return -1;
        try {
            final int port = Integer.parseInt(value);
            return port >= 1 && port <= 65535 ? port : -1;
        } catch (final NumberFormatException e) {
            return -1;
        }
    }
}
