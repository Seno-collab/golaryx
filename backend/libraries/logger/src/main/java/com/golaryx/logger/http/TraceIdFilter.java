package com.golaryx.logger.http;

import java.io.IOException;
import java.util.regex.Pattern;

import com.fasterxml.uuid.Generators;
import com.fasterxml.uuid.impl.TimeBasedEpochRandomGenerator;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.MDC;
import org.springframework.web.filter.OncePerRequestFilter;

public final class TraceIdFilter extends OncePerRequestFilter {
    private static final String HEADER = "X-Trace-Id";
    private static final String REQUEST_ATTRIBUTE = TraceIdFilter.class.getName() + ".traceId";
    private static final String MDC_KEY = "traceId";
    private static final Pattern UUID_V7 = Pattern.compile(
            "[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", Pattern.CASE_INSENSITIVE);
    private static final TimeBasedEpochRandomGenerator TRACE_IDS = Generators.timeBasedEpochRandomGenerator();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String traceId = getTraceId(request);
        if (traceId == null) {
            String incoming = request.getHeader(HEADER);
            traceId = incoming != null && UUID_V7.matcher(incoming).matches()
                    ? incoming : TRACE_IDS.generate().toString();
            request.setAttribute(REQUEST_ATTRIBUTE, traceId);
        }

        response.setHeader(HEADER, traceId);
        String previous = bindToMdc(traceId);
        try {
            chain.doFilter(request, response);
        }
        finally {
            bindToMdc(previous);
        }
    }

    @Override
    protected boolean shouldNotFilterAsyncDispatch() {
        return false;
    }

    @Override
    protected boolean shouldNotFilterErrorDispatch() {
        return false;
    }

    static String getTraceId(HttpServletRequest request) {
        return (String) request.getAttribute(REQUEST_ATTRIBUTE);
    }

    static String bindToMdc(String traceId) {
        String previous = MDC.get(MDC_KEY);
        if (traceId == null) {
            MDC.remove(MDC_KEY);
        }
        else {
            MDC.put(MDC_KEY, traceId);
        }
        return previous;
    }
}
