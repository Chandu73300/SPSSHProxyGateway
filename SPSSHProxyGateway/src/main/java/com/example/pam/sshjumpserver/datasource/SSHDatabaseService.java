package com.example.pam.sshjumpserver.datasource;

import java.sql.ResultSet;
import java.sql.SQLException;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@Transactional
public class SSHDatabaseService {
    
    private static final Logger log = LoggerFactory.getLogger(SSHDatabaseService.class);
    private JdbcTemplate jdbcTemplate;
    
    public SSHDatabaseService(JdbcTemplate jdbcTemplate) {
		this.jdbcTemplate = jdbcTemplate;
    	
    }
    
    public UserAuthInfo authenticateUserWithRowMapper(String userToken) {
    	try {
    		String sql = "SELECT pp.password, pp.system_user_name, pp.ip_address " +
    				"FROM pam_resources_mapping pr " +
    				"INNER JOIN pam_privileged_users pp " +
    				"ON pr.ip_address = pp.ip_address AND pr.system_user_name = pp.system_user_name " +
    				"WHERE pr.user_token = ? AND pr.status = 'LIVE'";

    		return jdbcTemplate.queryForObject(sql, new RowMapper<UserAuthInfo>() {
    			@Override
    			public UserAuthInfo mapRow(ResultSet rs, int rowNum) throws SQLException {
    				UserAuthInfo info = new UserAuthInfo();
    				info.setPassword(rs.getString("password"));
    				info.setSystemUserName(rs.getString("system_user_name"));
    				info.setIpAddress(rs.getString("ip_address"));
    				return info;
    			}
    		}, userToken);

    	} catch (EmptyResultDataAccessException e) {
    		log.warn("No user found for token: {}", userToken);
    		return null;
    	} catch (DataAccessException e) {
    		log.error("Database error during authentication for token: {}", userToken, e);
    		return null;
    	}
    }
}