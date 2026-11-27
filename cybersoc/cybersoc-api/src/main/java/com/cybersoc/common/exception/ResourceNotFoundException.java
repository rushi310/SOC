package com.cybersoc.common.exception;

import org.springframework.http.HttpStatus;

/** Thrown when an entity does not exist, or does not exist within the caller's tenant. */
public class ResourceNotFoundException extends BusinessException {

    public ResourceNotFoundException(String resource, Object id) {
        super(HttpStatus.NOT_FOUND, "RESOURCE_NOT_FOUND", resource + " '" + id + "' was not found.");
    }
}
