package com.cybersoc.hunting;

import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;

interface HuntEventRepository extends JpaRepository<HuntEvent, UUID> {}
