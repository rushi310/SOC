package com.cybersoc.alert;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface AlertEventRepository extends JpaRepository<AlertEvent, UUID> {}
