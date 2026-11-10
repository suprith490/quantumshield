package com.quantumshield.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import com.quantumshield.monitoring.OperationLoggingInterceptor;

@Configuration
public class WebMvcConfig implements WebMvcConfigurer {

    private final OperationLoggingInterceptor operationLoggingInterceptor;

    public WebMvcConfig(OperationLoggingInterceptor operationLoggingInterceptor) {
        this.operationLoggingInterceptor = operationLoggingInterceptor;
    }

    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        registry.addInterceptor(operationLoggingInterceptor)
                .addPathPatterns("/crypto/**", "/threat/**", "/research/benchmark/**");
    }
}
