package com.golaryx.logger.http;

import java.io.IOException;
import java.util.concurrent.TimeUnit;

import jakarta.servlet.AsyncEvent;
import jakarta.servlet.AsyncListener;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.InvalidMediaTypeException;
import org.springframework.http.MediaType;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.servlet.HandlerMapping;
import org.springframework.web.util.ContentCachingRequestWrapper;

public final class HttpLoggingFilter extends OncePerRequestFilter {
    private static final Logger LOG = LoggerFactory.getLogger(HttpLoggingFilter.class);
    private static final MediaType JSON_SUFFIX = new MediaType("application", "*+json");

    private final HttpLoggingProperties properties;
    private final JsonBodyRedactor redactor;

    public HttpLoggingFilter(HttpLoggingProperties properties) {
        this.properties = properties;
        this.redactor = new JsonBodyRedactor(properties.maskedKeys());
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!LOG.isInfoEnabled()) {
            chain.doFilter(request, response);
            return;
        }

        long start = System.nanoTime();
        var requestCapture = properties.logRequestBody() && isJson(request.getContentType())
                ? new RequestBodyCapture(request, properties.maxBodyBytes()) : null;
        var responseCapture = properties.logResponseBody()
                ? new ResponseBodyCapture(response, properties.maxBodyBytes()) : null;

        boolean completed = false;
        try {
            chain.doFilter(requestCapture == null ? request : requestCapture,
                    responseCapture == null ? response : responseCapture);
            completed = true;
        }
        finally {
            if (request.isAsyncStarted()) {
                logOnAsyncCompletion(request, response, start);
            }
            else {
                int status = completed || response.isCommitted()
                        ? response.getStatus() : HttpServletResponse.SC_INTERNAL_SERVER_ERROR;
                String requestBody = requestCapture == null ? "-" : requestCapture.redact(redactor);
                String responseBody = completed && responseCapture != null && isJson(response.getContentType())
                        && (status < 300 || status >= 400) ? responseCapture.redact(redactor) : "-";
                logExchange(request, status, start, requestBody, responseBody);
            }
        }
    }

    private static void logExchange(HttpServletRequest request, int status, long start,
            String requestBody, String responseBody) {
        Object route = request.getAttribute(HandlerMapping.BEST_MATCHING_PATTERN_ATTRIBUTE);
        LOG.info("http method={} route={} status={} durationMs={} requestBody={} responseBody={}",
                request.getMethod(), route == null ? "-" : route, status,
                TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start), requestBody, responseBody);
    }

    private static void logOnAsyncCompletion(HttpServletRequest request, HttpServletResponse response, long start) {
        String traceId = TraceIdFilter.getTraceId(request);
        try {
            request.getAsyncContext().addListener(new AsyncListener() {
                @Override
                public void onComplete(AsyncEvent event) {
                    String previous = TraceIdFilter.bindToMdc(traceId);
                    try {
                        logExchange(request, response.getStatus(), start, "-", "-");
                    }
                    finally {
                        TraceIdFilter.bindToMdc(previous);
                    }
                }

                @Override
                public void onStartAsync(AsyncEvent event) {
                    event.getAsyncContext().addListener(this);
                }

                @Override
                public void onTimeout(AsyncEvent event) {
                }

                @Override
                public void onError(AsyncEvent event) {
                }
            });
        }
        catch (IllegalStateException alreadyCompleted) {
            logExchange(request, response.getStatus(), start, "-", "-");
        }
    }

    private static boolean isJson(String contentType) {
        if (contentType == null) {
            return false;
        }
        try {
            MediaType mediaType = MediaType.parseMediaType(contentType);
            return MediaType.APPLICATION_JSON.includes(mediaType) || JSON_SUFFIX.includes(mediaType);
        }
        catch (InvalidMediaTypeException ignored) {
            return false;
        }
    }

    private static final class RequestBodyCapture extends ContentCachingRequestWrapper {
        private boolean overflow;

        RequestBodyCapture(HttpServletRequest request, int limit) {
            super(request, limit);
        }

        @Override
        protected void handleContentOverflow(int contentCacheLimit) {
            overflow = true;
        }

        String redact(JsonBodyRedactor redactor) {
            return overflow ? "[omitted]" : redactor.redact(getContentAsByteArray());
        }
    }
}
