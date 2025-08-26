package com.example.pam.sshjumpserver.server;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

import org.apache.sshd.server.Environment;
import org.apache.sshd.server.ExitCallback;
import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import com.example.pam.sshjumpserver.entity.SshCommandLogsEntity;
import com.example.pam.sshjumpserver.repository.SshCommandLogRepository;
import com.jcraft.jsch.ChannelShell;
import com.jcraft.jsch.JSch;
import com.jcraft.jsch.JSchException;
import com.jcraft.jsch.Session;

import jakarta.transaction.Transactional;

@Component
@Transactional
class CustomShellCommand implements Command {
    private InputStream in;
    private OutputStream out;
    private OutputStream err;
    private String sessionId;
    private Thread mainThread;
    private String targetHost;
    private String username;
    private String password;
    private Session linuxSession;
    private ExitCallback callback;
    private ChannelShell linuxShell;
    private OutputStream linuxInput;
    private InputStream linuxOutput;
    private InputStream linuxError;
    private Thread inputReaderThread;
    private Thread outputReaderThread;
    private Thread errorReaderThread;
    
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean connected = new AtomicBoolean(false);
    private final Map<String, String> sessionCommandCache = new ConcurrentHashMap<>();
    private static final Logger log = LoggerFactory.getLogger(CustomShellCommand.class);
    
    SshCommandLogRepository sshCommandLogRepository;
    
    public CustomShellCommand(SshCommandLogRepository sshCommandLogRepository) {
		this.sshCommandLogRepository = sshCommandLogRepository;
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
            targetHost = channel.getServerSession().getAttribute(CustomAuthenticator.TARGET_HOST);
            username = channel.getServerSession().getAttribute(CustomAuthenticator.ACTUAL_USERNAME);
            password = channel.getServerSession().getAttribute(CustomAuthenticator.TARGET_PASSWORD);
            
            if (targetHost == null || username == null || password == null) {
                log.error("Session information not found. Authentication may have failed.");
                callback.onExit(1);
                return;
            }
            
            sessionId = generateSessionId();
            log.info("Starting SSH proxy session to {}@{} with sessionId: {}", username, targetHost, sessionId);
            
            // Start the main thread
            running.set(true);
            mainThread = new Thread(this::run, "CustomCommand-" + targetHost);
            mainThread.start();
            
        } catch (Exception e) {
            log.error("Failed to start CustomCommand", e);
            callback.onExit(1);
        }
    }
    
    private String generateSessionId() {
        return username + "_" + targetHost + "_" + System.currentTimeMillis();
    }
    
    private void run() {
        try {
            if (!connectToLinuxServer()) {
                callback.onExit(1);
                return;
            }
            
            sendWelcomeMessage();
            startCommunicationThreads();
            waitForSessionEnd();
        } catch (Exception e) {
            log.error("Error in CustomCommand execution", e);
            sendError("Session error: " + e.getMessage());
        } finally {
            cleanup();
            callback.onExit(0);
        }
    }
    
    private boolean connectToLinuxServer() throws IOException {
        try {
            log.info("Attempting to connect to Linux server: {}@{}", username, targetHost);
            
            JSch jsch = new JSch();
            linuxSession = jsch.getSession(username, targetHost, 22);
            linuxSession.setPassword(password);
            linuxSession.setConfig("StrictHostKeyChecking", "no");
            linuxSession.setConfig("PreferredAuthentications", "password");
            
            log.debug("Connecting to Linux session...");
            linuxSession.connect(30000);
            log.debug("Linux session connected successfully");
            
            log.debug("Opening shell channel...");
            linuxShell = (ChannelShell) linuxSession.openChannel("shell");
            
            // Configure shell
            linuxShell.setPtyType("vt100");
            linuxShell.setPtySize(80, 24, 640, 480);
            
            // Set up streams
            linuxInput = linuxShell.getOutputStream();
            linuxOutput = linuxShell.getInputStream();
            linuxError = linuxShell.getExtInputStream();
            
            log.debug("Connecting shell channel...");
            linuxShell.connect(10000);
            log.debug("Shell channel connected successfully");
            
            connected.set(true);
            log.info("Successfully connected to Linux server: {}@{}", username, targetHost);
            return true;
            
        } catch (JSchException e) {
            log.error("Failed to connect to Linux server {}@{}: {}", username, targetHost, e.getMessage(), e);
            sendError("Failed to connect to target server: " + e.getMessage());
            return false;
        }
    }
    
    private void sendWelcomeMessage() {
        try {
            String welcome = String.format(
                """
                =================================================
                 Connected to %s@%s via SSH Gateway
                =================================================
                """,
                username, targetHost
            );
            out.write(welcome.getBytes());
            out.flush();
            
            linuxInput.write("".getBytes());
            linuxInput.flush();
        } catch (IOException e) {
            log.error("Failed to send welcome message", e);
        }
    }
    
    private void startCommunicationThreads() {
        // Thread 1: Read from client and send to Linux server
        inputReaderThread = new Thread(this::runInputReaderLoop, "InputReader-" + targetHost);
        
        // Thread 2: Read from Linux server and send to client
        outputReaderThread = new Thread(this::runOutputReaderLoop, "OutputReader-" + targetHost);
        
        // Thread 3: Handle error stream from Linux server
        errorReaderThread = new Thread(this::runErrorReaderLoop, "ErrorReader-" + targetHost);
        
        inputReaderThread.start();
        outputReaderThread.start();
        errorReaderThread.start();
        log.info("All communication threads started for {}", targetHost);
    }

    private void runInputReaderLoop() {
        byte[] buffer = new byte[1024];
        StringBuilder commandBuffer = new StringBuilder();
        
        try {
            log.info("Input reader thread started for {}", targetHost);
            while (shouldContinueReading()) {
                if (isInputAvailable()) {
                    boolean shouldBreak = processClientInput(buffer, commandBuffer);
                    if (shouldBreak) break;
                }
                Thread.sleep(10);
            }
        } catch (IOException e) {
            handleIOException(e, "reading from client");
        } catch (InterruptedException e) {
            handleInterruptedException("Input reader thread interrupted");
        }
        
        log.info("Input reader thread ended for {}", targetHost);
    }

    private void runOutputReaderLoop() {
        byte[] buffer = new byte[1024];
        StringBuilder responseBuffer = new StringBuilder();
        
        try {
            log.info("Output reader thread started for {}", targetHost);
            Thread.sleep(100);
            while (shouldContinueReading()) {
                if (isLinuxOutputAvailable()) {
                    boolean shouldBreak = processLinuxOutput(buffer, responseBuffer);
                    if (shouldBreak) break;
                } else {
                    Thread.sleep(50);
                }
            }
            
        } catch (IOException e) {
            handleIOException(e, "reading from Linux server");
        } catch (InterruptedException e) {
            handleInterruptedException("Output reader thread interrupted");
        }
        
        log.info("Output reader thread ended for {}", targetHost);
    }

    private void runErrorReaderLoop() {
        byte[] buffer = new byte[1024];
        
        try {
            log.info("Error reader thread started for {}", targetHost);
            while (shouldContinueReading()) {
                if (isErrorStreamAvailable()) {
                    processErrorStream(buffer);
                } else {
                    Thread.sleep(100);
                }
            }
        } catch (IOException e) {
            handleIOException(e, "reading error stream from Linux server");
        } catch (InterruptedException e) {
            handleInterruptedException("Error reader thread interrupted");
        }
        
        log.info("Error reader thread ended for {}", targetHost);
    }

    private boolean shouldContinueReading() {
        return running.get() && connected.get() && !Thread.currentThread().isInterrupted();
    }

    private boolean isInputAvailable() throws IOException {
        return in.available() > 0;
    }

    private boolean isLinuxOutputAvailable() {
        try {
        	return linuxOutput != null 
                    && linuxOutput.available() > 0
                    && linuxShell != null 
                    && linuxShell.isConnected();
        } catch (IOException e) {
            return false;
        }
    }

    private boolean isErrorStreamAvailable() {
        try {
            return linuxError != null && linuxError.available() > 0;
        } catch (IOException e) {
            return false;
        }
    }

    private boolean processClientInput(byte[] buffer, StringBuilder commandBuffer) throws IOException {
        int bytesRead = in.read(buffer);
        
        if (bytesRead == -1) {
            log.info("Client disconnected (input stream closed)");
            return true;
        }
        
        if (bytesRead <= 0) {
            return false;
        }
        
        String chunk = new String(buffer, 0, bytesRead);
        commandBuffer.append(chunk);
        if (isCommandComplete(chunk)) {
            processCompleteCommand(commandBuffer);
        }
        
        return false;
    }

    private boolean isCommandComplete(String chunk) {
        return chunk.contains("\r") || chunk.contains("\n");
    }

    private void processCompleteCommand(StringBuilder commandBuffer) throws IOException {
        String fullCommand = commandBuffer.toString().trim().replace("\\r", "\\\\r").replace("\\n", "\\\\n");
        log.info("Command from client: [{}]", fullCommand);
        
        cacheCommand(fullCommand);
        if (isRestrictedCommand(fullCommand)) {
            handleRestrictedCommand(fullCommand);
        } else {
            sendCommandToLinuxServer(commandBuffer.toString());
        }
        
        commandBuffer.setLength(0);
    }

    private void cacheCommand(String fullCommand) {
        String timestamp = new SimpleDateFormat("HH:mm:ss.SSS").format(new Date());
        sessionCommandCache.put(timestamp, fullCommand);
        log.debug("Cached command: {} -> {}", timestamp, fullCommand);
    }

    private void handleRestrictedCommand(String fullCommand) throws IOException {
        String errorMsg = "Error: Command is restricted and not allowed.\r\n";
        out.write(errorMsg.getBytes());
        out.flush();
        log.warn("Blocked restricted command: [{}]", fullCommand);
    }

    private void sendCommandToLinuxServer(String command) throws IOException {
        linuxInput.write(command.getBytes());
        linuxInput.flush();
    }

    private boolean processLinuxOutput(byte[] buffer, StringBuilder responseBuffer) throws IOException {
        int bytesRead = linuxOutput.read(buffer);
        if (bytesRead == -1 || linuxShell == null || !linuxShell.isConnected()) {
            log.info("Linux server output stream closed");
            return true;
        }
        
        if (bytesRead <= 0) {
            return false;
        }
        
        forwardOutputToClient(buffer, bytesRead);
        processResponseBuffer(buffer, bytesRead, responseBuffer);
        
        return false;
    }

    private void forwardOutputToClient(byte[] buffer, int bytesRead) throws IOException {
        out.write(buffer, 0, bytesRead);
        out.flush();
    }

    private void processResponseBuffer(byte[] buffer, int bytesRead, StringBuilder responseBuffer) {
        String chunk = new String(buffer, 0, bytesRead);
        responseBuffer.append(chunk);
        if (isPromptComplete(chunk)) {
            logCompleteResponse(responseBuffer);
            responseBuffer.setLength(0);
        }
    }

    private boolean isPromptComplete(String chunk) {
        return chunk.matches(".*root@.*:~#.*") || chunk.endsWith("# ") || chunk.contains("$ ");
    }

    private void logCompleteResponse(StringBuilder responseBuffer) {
        String fullResponse = responseBuffer.toString();
        String cleanedResponse = cleanTerminalOutput(fullResponse);
        
        if (!cleanedResponse.trim().isEmpty()) {
            log.info("Response from Linux server:\n{}", cleanedResponse);
        }
    }

    private void processErrorStream(byte[] buffer) throws IOException {
        int bytesRead = linuxError.read(buffer);
        if (bytesRead > 0) {
            err.write(buffer, 0, bytesRead);
            err.flush();
            
            String errorMsg = new String(buffer, 0, bytesRead);
            String sanitizedMsg = errorMsg.replace("\r", "\\\\r").replace("\n", "\\\\n");
            log.debug("Error from Linux server: [{}]", sanitizedMsg);
        }
    }

    private void handleIOException(IOException e, String context) {
        if (running.get() && !Thread.currentThread().isInterrupted()) {
            log.error("Error {}: {}", context, e.getMessage());
        }
    }

    private void handleInterruptedException(String message) {
        log.debug(message);
        Thread.currentThread().interrupt();
    }
    
    private boolean isRestrictedCommand(String command) {
        if (command == null) return false;
        String trimmed = command.trim();
        if (trimmed.matches("rm\\s+-rf\\s+/.*")) return true;
        if (trimmed.matches("mkfs(\\S*)\\b.*")) return true;
        if (trimmed.matches("chmod\\s+-R\\s+000\\s+/.*")) return true;
        return false;
    }
    
    private String cleanTerminalOutput(String rawOutput) {
        if (rawOutput == null || rawOutput.isEmpty()) {
            return "";
        }
        
        // Remove ANSI escape sequences (like [?2004l, [?2004h, etc.)
        String cleaned = rawOutput.replaceAll("\\x1B\\[[0-9;]*[a-zA-Z]", "");
        cleaned = cleaned.replaceAll("\\[\\?\\d+[lh]", "");
        String[] lines = cleaned.split("\\r?\\n");
        StringBuilder result = new StringBuilder();
        
        boolean foundCommand = false;
        for (String line : lines) {
            line = line.replace("\\r", "").trim();
            if (line.matches(".*root@.*:~#.*") || line.matches(".*\\$\\s*$") || line.matches(".*#\\s*$") || line.isEmpty()
            		|| (!foundCommand && isCommandEcho(line))) {
            	if (!foundCommand && isCommandEcho(line)) {
            		foundCommand = true;
            	}
            	
                continue;
            }
            
            if (!line.isEmpty()) {
                result.append(line).append("\n");
            }
        }
        
        return result.toString().trim();
    }
    
    private boolean isCommandEcho(String line) {
        String[] commonCommands = {"ls", "date", "pwd", "whoami", "cat", "grep", "find", "ps", "top", "df", "du"};
        String trimmed = line.trim();
        for (String cmd : commonCommands) {
            if (trimmed.equals(cmd) || trimmed.startsWith(cmd + " ")) {
                return true;
            }
        }
        
        return false;
    }
    
    private void waitForSessionEnd() {
        try {
            log.info("Session monitoring started for {}", targetHost);
            while (running.get() && connected.get() && !Thread.currentThread().isInterrupted()) {
                boolean inputAlive = inputReaderThread != null && inputReaderThread.isAlive();
                boolean outputAlive = outputReaderThread != null && outputReaderThread.isAlive();
                boolean errorAlive = errorReaderThread != null && errorReaderThread.isAlive();
            	
                if (linuxSession == null || !linuxSession.isConnected() || linuxShell == null || !linuxShell.isConnected() || (!inputAlive && !outputAlive)) {
                    log.warn("Linux session connection lost for {}", targetHost);
                    break;
                }
                
                log.debug("Thread status - Input: {}, Output: {}, Error: {}", inputAlive, outputAlive, errorAlive);
                Thread.sleep(1000);
            }
        } catch (InterruptedException e) {
            log.info("Session interrupted for {}", targetHost);
            Thread.currentThread().interrupt();
        }
    }
    
    private void sendError(String message) {
        try {
            if (err != null) {
                err.write((message + "\r\n").getBytes());
                err.flush();
            }
        } catch (IOException e) {
            log.error("Failed to send error message", e);
        }
    }
    
    private void cleanup() {
    	saveSessionCacheToDatabase();
        running.set(false);
        connected.set(false);
        
        interruptAndWaitForThread(inputReaderThread, "Input reader");
        interruptAndWaitForThread(outputReaderThread, "Output reader");
        interruptAndWaitForThread(errorReaderThread, "Error reader");
        
        if (linuxShell != null && linuxShell.isConnected()) {
            linuxShell.disconnect();
        }
        
        if (linuxSession != null && linuxSession.isConnected()) {
            linuxSession.disconnect();
        }
        
        closeStream(linuxInput);
        closeStream(linuxOutput);
        closeStream(linuxError);
        log.info("Cleanup completed for session: {}", sessionId);
    }
    
    private void interruptAndWaitForThread(Thread thread, String threadName) {
        if (thread != null && thread.isAlive()) {
            thread.interrupt();
            try {
                thread.join(2000);
                if (thread.isAlive()) {
                    log.warn("{} thread did not terminate gracefully", threadName);
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
    }
    
    private void closeStream(Closeable stream) {
        if (stream != null) {
            try {
                stream.close();
            } catch (IOException e) {
                log.debug("Error closing stream", e);
            }
        }
    }
    
    @Override
    public void destroy(ChannelSession channel) {
    	saveSessionCacheToDatabase();
        running.set(false);
        connected.set(false);
        if (mainThread != null && mainThread.isAlive()) {
            mainThread.interrupt();
            try {
                mainThread.join(5000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        
        cleanup();
    }
    
    private void saveSessionCacheToDatabase() {
        try {
            if (sessionCommandCache.isEmpty()) {
                log.info("No cached commands to save for session: {}", sessionId);
                return;
            }
            
            log.info("Saving session cache to database. Session: {}, Commands count: {}", sessionId, sessionCommandCache.size());
            
            SshCommandLogsEntity sessionEntity = new SshCommandLogsEntity();
            sessionEntity.setUsername(username);
            sessionEntity.setIpAddress(targetHost);
            sessionEntity.setExecutedAt(new Date());
            
            StringBuilder commandsJson = new StringBuilder();
            commandsJson.append("{");
            
            boolean first = true;
            for (Map.Entry<String, String> entry : sessionCommandCache.entrySet()) {
                if (!first) {
                    commandsJson.append(",");
                }
                
                commandsJson.append("\"").append(entry.getKey()).append("\":\"").append(entry.getValue().replace("\"", "\\\"")).append("\"");
                first = false;
            }
            
            commandsJson.append("}");
            
            sessionEntity.setCommand(commandsJson.toString());
            sshCommandLogRepository.save(sessionEntity);
            log.info("Successfully saved session cache for session: {}", sessionId);
            sessionCommandCache.clear();
        } catch (Exception e) {
            log.error("Failed to save session cache to database for session: {}", sessionId, e);
        }
    }
}
