package com.cybersoc.common.web;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

class CorrelationIdFilterTest {

    private final CorrelationIdFilter filter = new CorrelationIdFilter();

    @Test
    void reusesASafeIncomingRequestId() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(CorrelationIdFilter.HEADER, "frontend-req-12345");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, new MockFilterChain());

        assertThat(response.getHeader(CorrelationIdFilter.HEADER)).isEqualTo("frontend-req-12345");
    }

    @Test
    void replacesAnUnsafeRequestIdToPreventLogInjection() {
        String forged = "abc\r\nINFO fake log line";

        String resolved = CorrelationIdFilter.resolveTraceId(forged);

        assertThat(resolved).isNotEqualTo(forged).matches("^[a-f0-9]{32}$");
    }

    @Test
    void generatesAnIdWhenNoneIsSupplied() {
        assertThat(CorrelationIdFilter.resolveTraceId(null)).matches("^[a-f0-9]{32}$");
    }

    @Test
    void exposesTheIdInMdcDuringTheRequestAndClearsItAfterwards() throws Exception {
        AtomicReference<String> seenDuringRequest = new AtomicReference<>();
        MockFilterChain chain = new MockFilterChain(new jakarta.servlet.http.HttpServlet() {
            @Override
            protected void service(jakarta.servlet.http.HttpServletRequest req,
                                   jakarta.servlet.http.HttpServletResponse res) {
                seenDuringRequest.set(MDC.get(CorrelationIdFilter.MDC_KEY));
            }
        });
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(new MockHttpServletRequest(), response, chain);

        assertThat(seenDuringRequest.get()).isEqualTo(response.getHeader(CorrelationIdFilter.HEADER));
        assertThat(MDC.get(CorrelationIdFilter.MDC_KEY)).isNull();
    }
}
