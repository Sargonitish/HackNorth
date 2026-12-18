package com.traceguard.inboxshield.data.remote

import retrofit2.http.Body
import retrofit2.http.GET
import retrofit2.http.Header
import retrofit2.http.POST
import retrofit2.http.Url

data class ScanRequestDto(
    val id: String,
    val source: String,
    val app: String,
    val sender: String,
    val title: String,
    val body: String,
    val urls: List<String>,
    val timestamp: Long
)

data class ScanResponseDto(
    val verdict: String,
    val score: Int,
    val reasons: List<String>,
    val matched_rules: List<String>
)

data class AppLatestDto(
    val version_code: Int,
    val version_name: String,
    val release_notes: String = "",
    val download_page_url: String = ""
)

data class CheckUrlRequestDto(
    val url: String
)

data class CheckUrlResponseDto(
    val verdict: String,
    val score: Int,
    val reasons: List<String>,
    val matched_rules: List<String>,
    val resolved_url: String? = null,
    val checked_sources: List<String> = emptyList(),
    val degraded: Boolean = false
)

interface ScanApi {
    @POST
    suspend fun scan(
        @Url fullUrl: String,
        @Header("X-API-Key") apiKey: String,
        @Body request: ScanRequestDto
    ): ScanResponseDto

    @POST
    suspend fun checkUrl(
        @Url fullUrl: String,
        @Header("X-API-Key") apiKey: String,
        @Body request: CheckUrlRequestDto
    ): CheckUrlResponseDto

    @GET
    suspend fun latestApp(@Url fullUrl: String): AppLatestDto
}
