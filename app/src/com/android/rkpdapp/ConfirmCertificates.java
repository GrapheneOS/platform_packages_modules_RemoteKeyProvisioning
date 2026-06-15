/**
 * Copyright (C) 2025 The Android Open Source Project
 *
 * <p>Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file
 * except in compliance with the License. You may obtain a copy of the License at
 *
 * <p>http://www.apache.org/licenses/LICENSE-2.0
 *
 * <p>Unless required by applicable law or agreed to in writing, software distributed under the
 * License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 * express or implied. See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.android.rkpdapp;

import co.nstant.in.cbor.CborException;
import co.nstant.in.cbor.model.Array;
import co.nstant.in.cbor.model.ByteString;
import co.nstant.in.cbor.model.DataItem;
import co.nstant.in.cbor.model.Map;
import co.nstant.in.cbor.model.UnicodeString;
import com.android.rkpdapp.utils.CborUtils;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public class ConfirmCertificates {
    public static final UnicodeString HAL_INSTANCE_KEY = new UnicodeString("instance");
    public static final UnicodeString ERROR_INFO_KEY = new UnicodeString("error_info");
    public static final UnicodeString WARNING_INFO_KEY = new UnicodeString("warning_info");
    public static final UnicodeString REASON_KEY = new UnicodeString("reason");
    public static final UnicodeString STACK_TRACE_KEY = new UnicodeString("stack_trace");
    public static final UnicodeString CHAINS_KEY = new UnicodeString("chains");
    public static final UnicodeString CERTIFICATE_BUNDLE = new UnicodeString("certificate_bundle");
    public static final UnicodeString DER_CERTIFICATE_CHAINS =
            new UnicodeString("der_certificate_chains");
    public static final UnicodeString ACTIVE_INSTRUMENTATION_TESTS_KEY =
            new UnicodeString("active_instrumentation_tests");
    private static final Set<String> sActiveInstrumentationTests = ConcurrentHashMap.newKeySet();

    public abstract static class Payload {
        private final UnicodeString label;
        private final DataItem value;

        Payload(UnicodeString label, DataItem value) {
            this.label = label;
            this.value = value;
        }

        public UnicodeString getLabel() {
            return label;
        }

        public DataItem getValue() {
            return value;
        }
    }

    public static class DerCertificateChains extends Payload {
        public DerCertificateChains(List<byte[]> derCertificateChains) {
            super(DER_CERTIFICATE_CHAINS, encode(derCertificateChains));
        }

        public DerCertificateChains(byte[] derChain) {
            this(derChain == null ? List.of() : List.of(derChain));
        }

        private static Map encode(List<byte[]> derCertificateChains) {
            if (derCertificateChains == null) {
                derCertificateChains = List.of();
            }

            Array payloadArray = new Array();
            for (byte[] certChain : derCertificateChains) {
                payloadArray.add(new ByteString(certChain));
            }
            return new Map().put(CHAINS_KEY, payloadArray);
        }
    }

    public static class CertificateBundle extends Payload {
        public CertificateBundle(byte[] certificateBundle) {
            super(CERTIFICATE_BUNDLE, new ByteString(certificateBundle));
        }
    }

    /** The HAL instance that received the signed certificates. */
    private String halInstance;

    /** The error reason if any. */
    private Optional<String> errorReason;

    /** The stack trace if captured. */
    private Optional<String> stackTrace;

    /** The payload if any. */
    private Optional<Payload> payload;

    /** The kinds of outcome being confirmed by ConfirmCertificates. */
    public enum Status {
        SUCCESS,
        ERROR,
        WARNING
    }

    /** The outcome being confirmed by ConfirmCertificates. */
    private Status status;

    private ConfirmCertificates(
            String halInstance,
            Optional<String> errorReason,
            Optional<String> stackTrace,
            Optional<Payload> payload,
            Status status) {
        this.halInstance = (halInstance == null || halInstance.isEmpty()) ? "unknown" : halInstance;
        this.errorReason = errorReason;
        this.stackTrace = stackTrace;
        this.payload = payload;
        this.status = status;
    }

    public static ConfirmCertificates createSuccess(String halInstance) {
        return new ConfirmCertificates(
                halInstance, Optional.empty(), Optional.empty(), Optional.empty(), Status.SUCCESS);
    }

    public static ConfirmCertificates create(
            String halInstance, String reason, String stackTrace, Payload payload, Status status) {
        // Maximum length of the reason allowed by the server is 256.
        if (reason != null && reason.length() > 256) {
            reason = reason.substring(0, 256);
        }
        return new ConfirmCertificates(
                halInstance,
                Optional.ofNullable(reason),
                Optional.ofNullable(stackTrace),
                Optional.ofNullable(payload),
                status);
    }

    public byte[] buildCborBytes() throws RkpdException {
        Map confirmCertificatesInfo =
                new Map().put(HAL_INSTANCE_KEY, new UnicodeString(halInstance));
        if (status == Status.ERROR || status == Status.WARNING) {
            Map errorInfo = new Map();
            errorReason.ifPresent(r -> errorInfo.put(REASON_KEY, new UnicodeString(r)));
            stackTrace.ifPresent(s -> errorInfo.put(STACK_TRACE_KEY, new UnicodeString(s)));
            payload.ifPresent(p -> errorInfo.put(p.getLabel(), p.getValue()));
            UnicodeString key = (status == Status.ERROR) ? ERROR_INFO_KEY : WARNING_INFO_KEY;
            confirmCertificatesInfo.put(key, errorInfo);
        }

        Array activeInstrumentationTests = new Array();
        sActiveInstrumentationTests.stream()
                .limit(10)
                // These limits are defined by the server.
                .map(s -> s.length() > 128 ? s.substring(0, 128) : s)
                .map(UnicodeString::new)
                .forEach(activeInstrumentationTests::add);

        // Always include the active instrumentation tests even if empty. This makes tests
        // more stable since they don't depend on the set of actively running tests.
        confirmCertificatesInfo.put(
                ACTIVE_INSTRUMENTATION_TESTS_KEY, activeInstrumentationTests);

        try {
            return CborUtils.encodeCbor(confirmCertificatesInfo);
        } catch (CborException e) {
            throw new RkpdException(
                    RkpdException.ErrorCode.INTERNAL_ERROR,
                    "Failed to CBOR encode ConfirmCertificatesInfo to bytes",
                    e);
        }
    }

    public Status getType() {
        return status;
    }

    public static void addActiveInstrumentationTest(String testName) {
        sActiveInstrumentationTests.add(testName);
    }

    public static void removeActiveInstrumentationTest(String testName) {
        sActiveInstrumentationTests.remove(testName);
    }
}
