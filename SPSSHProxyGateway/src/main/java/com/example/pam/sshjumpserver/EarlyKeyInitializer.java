package com.example.pam.sshjumpserver;

import org.apache.logging.log4j.LogManager;
import org.springframework.beans.factory.config.BeanFactoryPostProcessor;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;

@Configuration
@Component
public class EarlyKeyInitializer implements BeanFactoryPostProcessor {

	private static final org.apache.logging.log4j.Logger LOGGER = LogManager.getLogger(EarlyKeyInitializer.class);

    @Override
    public void postProcessBeanFactory(ConfigurableListableBeanFactory beanFactory) {
        try {
            String password = "dHBt";
            Environment env = beanFactory.getBean(Environment.class);
            String baseLocation = env.getProperty("server.config.baseLocation");
            String pfxPath = baseLocation + "/tpm.pfx";
            EncryptAndDecryptUtility.setPrivateKey(EncryptAndDecryptUtility.getPrivateKey(pfxPath, password));
            EncryptAndDecryptUtility.setPublicKey(EncryptAndDecryptUtility.getPublicKey(pfxPath, password));
            LOGGER.info("✅ Keys loaded before DataSource initialization");
        } catch (Exception e) {
            LOGGER.error("❌ Error loading keys", e);
        }
    }
}
