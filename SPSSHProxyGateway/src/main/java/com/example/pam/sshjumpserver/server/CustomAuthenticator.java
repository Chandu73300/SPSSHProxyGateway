package com.example.pam.sshjumpserver.server;

import java.security.PublicKey;
import java.time.LocalDate;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;

import org.apache.sshd.common.AttributeRepository.AttributeKey;
import org.apache.sshd.server.auth.AsyncAuthException;
import org.apache.sshd.server.auth.password.PasswordAuthenticator;
import org.apache.sshd.server.auth.pubkey.PublickeyAuthenticator;
import org.apache.sshd.server.session.ServerSession;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import com.example.pam.sshjumpserver.EncryptAndDecryptUtility;
import com.example.pam.sshjumpserver.datasource.SSHDatabaseService;
import com.example.pam.sshjumpserver.datasource.UserAuthInfo;

@Service
public class CustomAuthenticator implements PasswordAuthenticator, PublickeyAuthenticator {
	
	private final SSHDatabaseService sshDatabaseService;
	
	public static final AttributeKey<String> TARGET_HOST = new AttributeKey<>();
    public static final AttributeKey<String> ACTUAL_USERNAME = new AttributeKey<>();
    public static final AttributeKey<String> TARGET_PASSWORD = new AttributeKey<>();
	
	private static final Logger log = LoggerFactory.getLogger(CustomAuthenticator.class);
	
	public CustomAuthenticator(SSHDatabaseService sshDatabaseService) {
		this.sshDatabaseService = sshDatabaseService;
	}
	
    @Override
    public boolean authenticate(String username, String password, ServerSession session) throws AsyncAuthException {
        return true;
    }
    
    @Override
    public boolean authenticate(String token, PublicKey key, ServerSession session) {
    	if(!isValidTokenDate(token)) {
			log.warn("Invalid token date format: {}", token);
			return false;
    	}
    	
    	UserAuthInfo userAuthinfo = sshDatabaseService.authenticateUserWithRowMapper(token);
    	if (userAuthinfo == null) {
			log.warn("Authentication failed for token: {}", token);
			return false;
		} else {
			session.setAttribute(ACTUAL_USERNAME, userAuthinfo.getSystemUserName());
	        session.setAttribute(TARGET_HOST, userAuthinfo.getIpAddress()); // This should be set to the target host if needed
	        
	        try {
				session.setAttribute(TARGET_PASSWORD, EncryptAndDecryptUtility.decrypt(EncryptAndDecryptUtility.privateKey, userAuthinfo.getPassword()));
			} catch (Exception e) {
				log.info(String.format("Error while decrypting password: %s", e.getMessage()));
			} 
	        
	        return true;
    	}
    }
    
    public static boolean isValidTokenDate(String token) {
        if (token == null || !token.contains("#")) {
            return false;
        }

        String[] parts = token.split("#");
        if (parts.length != 2) {
            return false;
        }

        String dateStr = parts[1];  // e.g., "20250717"
        DateTimeFormatter formatter = DateTimeFormatter.ofPattern("yyyyMMdd");

        try {
        	LocalDate tokenDate = LocalDate.parse(dateStr, formatter);
            LocalDate today = LocalDate.now();
            
            return tokenDate.isAfter(today) || tokenDate.isEqual(today);
        } catch (DateTimeParseException e) {
            return false;
        }
    }
}