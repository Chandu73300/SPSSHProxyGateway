package com.example.pam.sshjumpserver.server;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;

class CustomCommand implements Command {
    private final String command;
    private InputStream in;
    private OutputStream out;
    private OutputStream err;
    private ExitCallback callback;
    
    public CustomCommand(String command) {
        this.command = command;
    }
    
    @Override
    public void setInputStream(InputStream in) {
        this.in = in;
    }
    
    @Override
    public void setOutputStream(OutputStream out) {
        this.out = out;
    }
    
    @Override
    public void setErrorStream(OutputStream err) {
        this.err = err;
    }
    
    @Override
    public void setExitCallback(ExitCallback callback) {
        this.callback = callback;
    }
    
    @Override
    public void start(ChannelSession channel, Environment env) throws IOException {
        try {
            String response = "Command executed: " + command + "\n";
            out.write(response.getBytes());
            out.flush();
            callback.onExit(0);
        } catch (Exception e) {
            if (err != null) {
                String error = "Command execution failed: " + e.getMessage() + "\n";
                err.write(error.getBytes());
                err.flush();
            }
            if (callback != null) {
                callback.onExit(1);
            }
        }
    }

    @Override
    public void destroy(ChannelSession channel) throws Exception {
        if (in != null) {
            try {
                in.close();
            } catch (IOException e) {
                // Ignore close errors
            }
        }
        if (out != null) {
            try {
                out.close();
            } catch (IOException e) {
                // Ignore close errors
            }
        }
        if (err != null) {
            try {
                err.close();
            } catch (IOException e) {
                // Ignore close errors
            }
        }
    }
}