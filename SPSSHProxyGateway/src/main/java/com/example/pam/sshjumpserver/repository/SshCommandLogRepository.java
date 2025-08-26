package com.example.pam.sshjumpserver.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import com.example.pam.sshjumpserver.entity.SshCommandLogsEntity;

@Repository
public interface SshCommandLogRepository extends JpaRepository<SshCommandLogsEntity, Long> {
	
}
