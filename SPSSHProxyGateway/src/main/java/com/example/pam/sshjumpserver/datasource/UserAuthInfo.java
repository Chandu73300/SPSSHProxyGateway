package com.example.pam.sshjumpserver.datasource;

public class UserAuthInfo {
    private String password;
    private String systemUserName;
    private String ipAddress;
    
    // Getters and setters
    public String getPassword() { return password; }
    public void setPassword(String password) { this.password = password; }
    
    public String getSystemUserName() { return systemUserName; }
    public void setSystemUserName(String systemUserName) { this.systemUserName = systemUserName; }
    
    public String getIpAddress() { return ipAddress; }
    public void setIpAddress(String ipAddress) { this.ipAddress = ipAddress; }
}
