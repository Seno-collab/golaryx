package com.golaryx.logger.http;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpServletResponseWrapper;

final class ResponseBodyCapture extends HttpServletResponseWrapper {
    private final int limit;
    private final ByteArrayOutputStream body = new ByteArrayOutputStream();
    private ServletOutputStream output;
    private boolean overflow;

    ResponseBodyCapture(HttpServletResponse response, int limit) {
        super(response);
        this.limit = limit;
    }

    @Override
    public ServletOutputStream getOutputStream() throws IOException {
        if (output == null) {
            ServletOutputStream delegate = super.getOutputStream();
            output = new ServletOutputStream() {
                @Override
                public void write(int value) throws IOException {
                    delegate.write(value);
                    if (canCapture(1)) {
                        body.write(value);
                    }
                }

                @Override
                public void write(byte[] bytes, int offset, int length) throws IOException {
                    delegate.write(bytes, offset, length);
                    if (canCapture(length)) {
                        body.write(bytes, offset, length);
                    }
                }

                @Override
                public void flush() throws IOException {
                    delegate.flush();
                }

                @Override
                public void close() throws IOException {
                    delegate.close();
                }

                @Override
                public boolean isReady() {
                    return delegate.isReady();
                }

                @Override
                public void setWriteListener(WriteListener listener) {
                    delegate.setWriteListener(listener);
                }
            };
        }
        return output;
    }

    @Override
    public void resetBuffer() {
        super.resetBuffer();
        clearCapture();
    }

    @Override
    public void reset() {
        super.reset();
        clearCapture();
        output = null;
    }

    @Override
    public void sendError(int status) throws IOException {
        super.sendError(status);
        clearCapture();
    }

    @Override
    public void sendError(int status, String message) throws IOException {
        super.sendError(status, message);
        clearCapture();
    }

    String redact(JsonBodyRedactor redactor) {
        return overflow ? "[omitted]" : redactor.redact(body.toByteArray());
    }

    private boolean canCapture(int length) {
        if (length > limit - body.size()) {
            body.reset();
            overflow = true;
        }
        return !overflow;
    }

    private void clearCapture() {
        body.reset();
        overflow = false;
    }
}
