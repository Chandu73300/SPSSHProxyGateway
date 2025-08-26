package com.example.pam.sshjumpserver.server;

import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.shell.ShellFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.stereotype.Component;

@Component
class CustomShellFactory implements ShellFactory {
	
	private final ApplicationContext context;
	
	public CustomShellFactory(ApplicationContext context) {
        this.context = context;
    }

    @Override
    public Command createShell(ChannelSession channel) {
        return context.getBean(CustomShellCommand.class);
    }
}
