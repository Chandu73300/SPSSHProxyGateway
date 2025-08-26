package com.example.pam.sshjumpserver.server;

import org.apache.sshd.server.channel.ChannelSession;
import org.apache.sshd.server.command.Command;
import org.apache.sshd.server.command.CommandFactory;

class CustomCommandFactory implements CommandFactory {
    @Override
    public Command createCommand(ChannelSession channel, String command) {
        return new CustomCommand(command);
    }
}