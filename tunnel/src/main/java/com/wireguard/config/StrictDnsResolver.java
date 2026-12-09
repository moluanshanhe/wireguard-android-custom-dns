/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

package com.wireguard.config;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.IDN;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Tiny DNS stub resolver that talks to one explicit recursive resolver over UDP/53.
 * <p>
 * It exists because {@link InetAddress} always goes through the platform resolver, whose answers are
 * cached (and shared with every other app), so a peer that follows a dynamic DNS name would keep
 * connecting to a stale address. Queries built here are sent directly to the configured server, are
 * never cached, and are answered by that server alone, so every call yields the current address.
 * <p>
 * The class intentionally implements only what is needed to read A and AAAA records: no EDNS, no
 * TCP fallback, no search domains, no caching. A and AAAA are queried separately so that IPv4 can be
 * preferred, mirroring the behaviour of the system-based path in {@link InetEndpoint}.
 */
final class StrictDnsResolver {
    private static final int TIMEOUT_MILLIS = 2000;
    private static final int ATTEMPTS = 2;
    private static final int MAX_RESPONSE_SIZE = 1500;
    private static final int HEADER_SIZE = 12;
    private static final int TYPE_A = 1;
    private static final int TYPE_AAAA = 28;
    private static final int CLASS_IN = 1;
    private static final int RCODE_NXDOMAIN = 3;
    private static final int RCODE_REFUSED = 5;

    private static final SecureRandom RANDOM = new SecureRandom();

    private StrictDnsResolver() {
    }

    /**
     * Resolves {@code host} to a single address, preferring IPv4.
     *
     * @param host       hostname to look up
     * @param serverHost numeric address of the DNS server
     * @param serverPort port the DNS server listens on
     * @return the first IPv4 address, or the first IPv6 address if there is no IPv4 record
     * @throws UnknownHostException if the server cannot be used or does not answer usefully
     */
    static InetAddress resolve(final String host, final String serverHost, final int serverPort)
            throws UnknownHostException {
        final InetAddress server;
        try {
            server = InetAddresses.parse(serverHost);
        } catch (final ParseException e) {
            throw new UnknownHostException("DNS server " + serverHost + " is not a numeric address");
        }

        final String asciiHost;
        try {
            asciiHost = IDN.toASCII(host, IDN.ALLOW_UNASSIGNED);
        } catch (final IllegalArgumentException e) {
            throw new UnknownHostException("Invalid hostname " + host);
        }
        if (asciiHost.isEmpty() || asciiHost.length() > 253)
            throw new UnknownHostException("Invalid hostname " + host);
        for (final String label : asciiHost.split("\\.", -1)) {
            if (label.length() > 63)
                throw new UnknownHostException("Invalid hostname " + host);
        }

        String lastError = "no response";
        for (int attempt = 0; attempt < ATTEMPTS; ++attempt) {
            try {
                final InetAddress v4 = queryFirst(server, serverPort, asciiHost, TYPE_A);
                if (v4 != null)
                    return v4;
                final InetAddress v6 = queryFirst(server, serverPort, asciiHost, TYPE_AAAA);
                if (v6 != null)
                    return v6;
                lastError = "no A/AAAA record";
                break;
            } catch (final Failure failure) {
                lastError = failure.getMessage();
                if (failure.permanent)
                    break;
            }
        }
        throw new UnknownHostException(host + ": " + lastError + " (via " + serverHost + ")");
    }

    private static InetAddress queryFirst(final InetAddress server, final int port, final String host,
                                          final int type) throws Failure {
        final List<InetAddress> addresses = query(server, port, host, type);
        return addresses.isEmpty() ? null : addresses.get(0);
    }

    private static List<InetAddress> query(final InetAddress server, final int port, final String host,
                                           final int type) throws Failure {
        final int id = RANDOM.nextInt(0x10000);
        final byte[] request = buildQuery(id, host, type);
        final byte[] response;
        try (DatagramSocket socket = new DatagramSocket()) {
            // Connecting restricts the socket to datagrams coming back from the queried server.
            socket.connect(server, port);
            socket.setSoTimeout(TIMEOUT_MILLIS);
            socket.send(new DatagramPacket(request, request.length));
            final byte[] buffer = new byte[MAX_RESPONSE_SIZE];
            final DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
            socket.receive(packet);
            response = Arrays.copyOf(buffer, packet.getLength());
        } catch (final SocketTimeoutException e) {
            throw new Failure("timed out after " + TIMEOUT_MILLIS + "ms", false);
        } catch (final IOException e) {
            final String message = e.getMessage();
            throw new Failure(message == null ? e.getClass().getSimpleName() : message, false);
        }
        return parseResponse(response, id, type);
    }

    private static byte[] buildQuery(final int id, final String host, final int type) {
        final ByteArrayOutputStream out = new ByteArrayOutputStream(64 + host.length());
        out.write(id >> 8);
        out.write(id);
        out.write(0x01); // RD
        out.write(0x00);
        out.write(0x00); // QDCOUNT
        out.write(0x01);
        out.write(0x00); // ANCOUNT
        out.write(0x00);
        out.write(0x00); // NSCOUNT
        out.write(0x00);
        out.write(0x00); // ARCOUNT
        out.write(0x00);
        for (final String label : host.split("\\.", -1)) {
            if (label.isEmpty())
                continue;
            final byte[] bytes = label.getBytes(StandardCharsets.US_ASCII);
            out.write(bytes.length);
            out.write(bytes, 0, bytes.length);
        }
        out.write(0x00);
        out.write(type >> 8);
        out.write(type);
        out.write(0x00); // QCLASS
        out.write(CLASS_IN);
        return out.toByteArray();
    }

    private static List<InetAddress> parseResponse(final byte[] data, final int id, final int type)
            throws Failure {
        if (data.length < HEADER_SIZE)
            throw new Failure("truncated header", false);
        if (readU16(data, 0) != id)
            throw new Failure("mismatched transaction id", false);
        final int flags = readU16(data, 2);
        if ((flags & 0x8000) == 0)
            throw new Failure("not a response", false);
        if ((flags & 0x0200) != 0)
            throw new Failure("truncated response", false);
        final int rcode = flags & 0x000F;
        if (rcode == RCODE_NXDOMAIN)
            throw new Failure("NXDOMAIN", true);
        if (rcode == RCODE_REFUSED)
            throw new Failure("REFUSED", true);
        if (rcode != 0)
            throw new Failure("rcode " + rcode, false);

        final int questions = readU16(data, 4);
        final int answers = readU16(data, 6);
        int offset = HEADER_SIZE;
        for (int i = 0; i < questions; ++i) {
            offset = skipName(data, offset);
            if (offset + 4 > data.length)
                throw new Failure("truncated question", false);
            offset += 4;
        }

        final List<InetAddress> addresses = new ArrayList<>();
        final int expectedLength = type == TYPE_A ? 4 : 16;
        for (int i = 0; i < answers; ++i) {
            offset = skipName(data, offset);
            if (offset + 10 > data.length)
                throw new Failure("truncated answer", false);
            final int rrType = readU16(data, offset);
            final int rrClass = readU16(data, offset + 2);
            final int rdLength = readU16(data, offset + 8);
            offset += 10;
            if (offset + rdLength > data.length)
                throw new Failure("truncated record data", false);
            // Answer names are not matched against the question so that CNAME chains, which put the
            // address on a different owner name, still resolve.
            if (rrClass == CLASS_IN && rrType == type && rdLength == expectedLength) {
                final byte[] address = Arrays.copyOfRange(data, offset, offset + rdLength);
                try {
                    addresses.add(InetAddress.getByAddress(address));
                } catch (final UnknownHostException ignored) {
                }
            }
            offset += rdLength;
        }
        return addresses;
    }

    private static int skipName(final byte[] data, final int start) throws Failure {
        int offset = start;
        while (true) {
            if (offset >= data.length)
                throw new Failure("truncated name", false);
            final int length = data[offset] & 0xFF;
            if (length == 0)
                return offset + 1;
            if ((length & 0xC0) == 0xC0) {
                if (offset + 1 >= data.length)
                    throw new Failure("truncated name pointer", false);
                return offset + 2;
            }
            offset += 1 + length;
        }
    }

    private static int readU16(final byte[] data, final int offset) {
        return (data[offset] & 0xFF) << 8 | data[offset + 1] & 0xFF;
    }

    /**
     * Distinguishes errors that a retry could fix (timeouts, dropped datagrams) from errors that
     * are final for this query (NXDOMAIN, REFUSED).
     */
    private static final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        private final boolean permanent;

        Failure(final String message, final boolean permanent) {
            super(message);
            this.permanent = permanent;
        }
    }
}
