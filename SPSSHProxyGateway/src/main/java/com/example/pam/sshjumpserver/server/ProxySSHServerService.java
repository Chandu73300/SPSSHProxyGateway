package com.example.pam.sshjumpserver.server;

import java.io.IOException;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import org.apache.sshd.server.SshServer;
import org.apache.sshd.server.keyprovider.SimpleGeneratorHostKeyProvider;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;

@Service
public class ProxySSHServerService {
    
    private SshServer sshd;
    private final Set<String> authorizedUsers = new HashSet<>();
    private final ExecutorService executorService = Executors.newCachedThreadPool();
    
    private static final org.slf4j.Logger log = LoggerFactory.getLogger(ProxySSHServerService.class);
    
    @Value("${ssh.server.port:2222}")
    private int sshPort;
    
    @Value("${ssh.server.auto-start:true}")
    private boolean autoStart;
    
    @Value("${ssh.server.host-key-path:#{null}}")
    private String hostKeyPath;
    
    private CustomAuthenticator customAuthenticator;
    private CustomShellFactory shellFactory;

    public ProxySSHServerService(CustomShellFactory shellFactory, CustomAuthenticator customAuthenticator) {
        this.shellFactory = shellFactory;
        this.customAuthenticator = customAuthenticator;
        initializeAuthorizedUsers();
    }
    
    private void initializeAuthorizedUsers() {
        // Add authorized users - handle both IPv4 and IPv6
        // authorizedUsers.add("root@127.0.0.1"); // IPv4 localhost
        // authorizedUsers.add("root@0:0:0:0:0:0:0:1"); // IPv6 localhost
        // authorizedUsers.add("root@::1"); // IPv6 localhost short form
    }
    
    @PostConstruct
    public void initialize() {
        if (autoStart) {
            try {
                startServer();
            } catch (IOException e) {
                log.error("Failed to auto-start SSH server", e);
            }
        }
    }
    
    public void startServer() throws IOException {
        if (sshd != null && sshd.isStarted()) {
            log.warn("SSH Server is already running on port {}", sshPort);
            return;
        }
        
        sshd = SshServer.setUpDefaultServer();
        sshd.setPort(sshPort);
        
        // Set host key provider
        sshd.setKeyPairProvider(new SimpleGeneratorHostKeyProvider());
        
        // Set authenticators
        sshd.setPasswordAuthenticator(customAuthenticator);
        sshd.setPublickeyAuthenticator(customAuthenticator);
        
        // Disable unused authentication methods
        sshd.setKeyboardInteractiveAuthenticator(null);
        sshd.setGSSAuthenticator(null);
        
        sshd.setShellFactory(shellFactory);
        sshd.setCommandFactory(new CustomCommandFactory());
        
        sshd.start();
        log.info("SSH Server started on port {}", sshPort);
        log.info("Authorized users: {}", authorizedUsers);
    }
    
    @PreDestroy
    public void stopServer() throws IOException {
        log.info("Stopping SSH server...");
        if (sshd != null && sshd.isStarted()) {
            sshd.stop();
            log.info("SSH Server stopped");
        }
        
        executorService.shutdown();
        try {
            if (!executorService.awaitTermination(30, TimeUnit.SECONDS)) {
                executorService.shutdownNow();
            }
        } catch (InterruptedException e) {
            executorService.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
    
    public boolean isRunning() {
        return sshd != null && sshd.isStarted();
    }
    
    public int getPort() {
        return sshPort;
    }
    
    public Set<String> getAuthorizedUsers() {
        return new HashSet<>(authorizedUsers);
    }
    
    public void addAuthorizedUser(String user) {
        authorizedUsers.add(user);
        log.info("Added authorized user: {}", user);
    }
    
    public void removeAuthorizedUser(String user) {
        authorizedUsers.remove(user);
        log.info("Removed authorized user: {}", user);
    }
}
