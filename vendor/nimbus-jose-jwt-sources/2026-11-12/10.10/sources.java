==== com/nimbusds/jose/Algorithm.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import com.nimbusds.jose.util.JSONStringUtils;
import net.jcip.annotations.Immutable;

import java.io.Serializable;
import java.util.Objects;


/**
 * The base class for algorithm names, with optional implementation 
 * requirement. This class is immutable.
 *
 * <p>Includes constants for the following standard algorithm names:
 *
 * <ul>
 *     <li>{@link #NONE none}
 * </ul>
 *
 * @author Vladimir Dzhuvinov 
 * @version 2024-04-20
 */
@Immutable
public class Algorithm implements Serializable {


	private static final long serialVersionUID = 1L;


	/**
	 * No algorithm (unsecured JOSE object without signature / encryption).
	 */
	public static final Algorithm NONE = new Algorithm("none", Requirement.REQUIRED);


	/**
	 * The algorithm name.
	 */
	private final String name;


	/**
	 * The implementation requirement, {@code null} if not known.
	 */
	private final Requirement requirement;


	/**
	 * Creates a new JOSE algorithm name.
	 *
	 * @param name The algorithm name. Must not be {@code null}.
	 * @param req  The implementation requirement, {@code null} if not 
	 *             known.
	 */
	public Algorithm(final String name, final Requirement req) {
		this.name = Objects.requireNonNull(name);
		requirement = req;
	}


	/**
	 * Creates a new JOSE algorithm name.
	 *
	 * @param name The algorithm name. Must not be {@code null}.
	 */
	public Algorithm(final String name) {

		this(name, null);
	}


	/**
	 * Gets the name of this algorithm.
	 *
	 * @return The algorithm name.
	 */
	public final String getName() {

		return name;
	}


	/**
	 * Gets the implementation requirement of this algorithm.
	 *
	 * @return The implementation requirement, {@code null} if not known.
	 */
	public final Requirement getRequirement() {

		return requirement;
	}


	/**
	 * Overrides {@code Object.hashCode()}.
	 *
	 * @return The object hash code.
	 */
	@Override
	public final int hashCode() {

		return name.hashCode();
	}


	/**
	 * Overrides {@code Object.equals()}.
	 *
	 * @param object The object to compare to.
	 *
	 * @return {@code true} if the objects have the same value, otherwise
	 *         {@code false}.
	 */
	@Override
	public boolean equals(final Object object) {

		return object instanceof Algorithm &&
			this.toString().equals(object.toString());
	}


	/**
	 * Returns the string representation of this algorithm.
	 *
	 * @see #getName
	 *
	 * @return The string representation.
	 */
	@Override
	public final String toString() {

		return name;
	}


	/**
	 * Returns the JSON string representation of this algorithm.
	 * 
	 * @return The JSON string representation.
	 */
	public final String toJSONString() {
		return  JSONStringUtils.toJSONString(name);
	}
	
	/**
	 * Parses an optional algorithm.
	 *
	 * @param s The string to parse. May be {@code null}.
	 *
	 * @return  The JOSE algorithm, {@code null} if not specified.
	 */
	public static Algorithm parse(final String s) {
	    
		if(s == null) {
			return null;
		} else {
			return new Algorithm(s);
		}
	}
}
==== com/nimbusds/jose/AlgorithmFamily.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import java.util.Collection;
import java.util.LinkedHashSet;

import net.jcip.annotations.Immutable;


/**
 * Algorithm family.
 *
 * @author Vladimir Dzhuvinov
 * @version 2016-08-24
 */
@Immutable
class AlgorithmFamily <T extends Algorithm> extends LinkedHashSet<T> {


	private static final long serialVersionUID = 1L;


	/**
	 * Creates a new algorithm family.
	 *
	 * @param algs The algorithms of the family. Must not be {@code null}.
	 */
	public AlgorithmFamily(final T ... algs) {
		for (T alg: algs) {
			super.add(alg);
		}
	}


	@Override
	public boolean add(final T alg) {
		throw new UnsupportedOperationException();
	}


	@Override
	public boolean addAll(final Collection<? extends T> algs) {
		throw new UnsupportedOperationException();
	}


	@Override
	public boolean remove(final Object o) {
		throw new UnsupportedOperationException();
	}


	@Override
	public boolean removeAll(final Collection<?> c) {
		throw new UnsupportedOperationException();
	}


	@Override
	public boolean retainAll(final Collection<?> c) {
		throw new UnsupportedOperationException();
	}
}
==== com/nimbusds/jose/Header.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import java.io.Serializable;
import java.text.ParseException;
import java.util.*;

import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;


/**
 * The base abstract class for unsecured ({@code alg=none}), JSON Web Signature
 * (JWS) and JSON Web Encryption (JWE) headers.
 *
 * <p>The header may also include {@link #getCustomParams custom
 * parameters}; these will be serialised and parsed along the registered ones.
 *
 * @author Vladimir Dzhuvinov
 * @version 2021-08-11
 */
public abstract class Header implements Serializable {
	
	
	/**
	 * The max allowed string length when parsing a JOSE header (after the
	 * BASE64URL decoding). 20K chars should be sufficient to accommodate
	 * JOSE headers with an X.509 certificate chain in the {@code x5c}
	 * header parameter.
	 */
	public static final int MAX_HEADER_STRING_LENGTH = 20_000;


	private static final long serialVersionUID = 1L;


	/**
	 * The algorithm ({@code alg}) parameter.
	 */
	private final Algorithm alg;


	/**
	 * The JOSE object type ({@code typ}) parameter.
	 */
	private final JOSEObjectType typ;


	/**
	 * The content type ({@code cty}) parameter.
	 */
	private final String cty;


	/**
	 * The critical headers ({@code crit}) parameter.
	 */
	private final Set<String> crit;


	/**
	 * Custom header parameters.
	 */
	private final Map<String,Object> customParams;


	/**
	 * Empty custom parameters constant.
	 */
	private static final Map<String,Object> EMPTY_CUSTOM_PARAMS =
		Collections.unmodifiableMap(new HashMap<String,Object>());


	/**
	 * The original parsed Base64URL, {@code null} if the header was 
	 * created from scratch.
	 */
	private final Base64URL parsedBase64URL;


	/**
	 * Creates a new abstract header.
	 *
	 * @param alg             The algorithm ({@code alg}) parameter. Must
	 *                        not be {@code null}.
	 * @param typ             The type ({@code typ}) parameter,
	 *                        {@code null} if not specified.
	 * @param cty             The content type ({@code cty}) parameter,
	 *                        {@code null} if not specified.
	 * @param crit            The names of the critical header
	 *                        ({@code crit}) parameters, empty set or
	 *                        {@code null} if none.
	 * @param customParams    The custom parameters, empty map or
	 *                        {@code null} if none.
	 * @param parsedBase64URL The parsed Base64URL, {@code null} if the
	 *                        header is created from scratch.
	 */
	protected Header(final Algorithm alg,
			 final JOSEObjectType typ,
			 final String cty, Set<String> crit,
			 final Map<String,Object> customParams,
			 final Base64URL parsedBase64URL) {

		this.alg = alg;
		this.typ = typ;
		this.cty = cty;

		if (crit != null) {
			// Copy and make unmodifiable
			this.crit = Collections.unmodifiableSet(new HashSet<>(crit));
		} else {
			this.crit = null;
		}

		if (customParams != null) {
			// Copy and make unmodifiable
			this.customParams = Collections.unmodifiableMap(new HashMap<>(customParams));
		} else {
			this.customParams = EMPTY_CUSTOM_PARAMS;
		}

		this.parsedBase64URL = parsedBase64URL;
	}


	/**
	 * Deep copy constructor.
	 *
	 * @param header The header to copy. Must not be {@code null}.
	 */
	protected Header(final Header header) {

		this(
			header.getAlgorithm(),
			header.getType(),
			header.getContentType(),
			header.getCriticalParams(),
			header.getCustomParams(),
			header.getParsedBase64URL());
	}


	/**
	 * Gets the algorithm ({@code alg}) parameter.
	 *
	 * @return The algorithm parameter.
	 */
	public Algorithm getAlgorithm() {

		return alg;
	}


	/**
	 * Gets the type ({@code typ}) parameter.
	 *
	 * @return The type parameter, {@code null} if not specified.
	 */
	public JOSEObjectType getType() {

		return typ;
	}


	/**
	 * Gets the content type ({@code cty}) parameter.
	 *
	 * @return The content type parameter, {@code null} if not specified.
	 */
	public String getContentType() {

		return cty;
	}


	/**
	 * Gets the critical header parameters ({@code crit}) parameter.
	 *
	 * @return The names of the critical header parameters, as a
	 *         unmodifiable set, {@code null} if not specified.
	 */
	public Set<String> getCriticalParams() {

		return crit;
	}


	/**
	 * Gets a custom (non-registered) parameter.
	 *
	 * @param name The name of the custom parameter. Must not be
	 *             {@code null}.
	 *
	 * @return The custom parameter, {@code null} if not specified.
	 */
	public Object getCustomParam(final String name) {

		return customParams.get(name);
	}


	/**
	 * Gets the custom (non-registered) parameters.
	 *
	 * @return The custom parameters, as a unmodifiable map, empty map if
	 *         none.
	 */
	public Map<String,Object> getCustomParams() {

		return customParams;
	}


	/**
	 * Gets the original Base64URL used to create this header.
	 *
	 * @return The parsed Base64URL, {@code null} if the header was created
	 *         from scratch.
	 */
	public Base64URL getParsedBase64URL() {

		return parsedBase64URL;
	}


	/**
	 * Gets the names of all included parameters (registered and custom) in
	 * the header instance.
	 *
	 * @return The included parameters.
	 */
	public Set<String> getIncludedParams() {

		Set<String> includedParameters =
			new HashSet<>(getCustomParams().keySet());

		if (getAlgorithm() != null) {
			includedParameters.add(HeaderParameterNames.ALGORITHM);
		}

		if (getType() != null) {
			includedParameters.add(HeaderParameterNames.TYPE);
		}

		if (getContentType() != null) {
			includedParameters.add(HeaderParameterNames.CONTENT_TYPE);
		}

		if (getCriticalParams() != null && ! getCriticalParams().isEmpty()) {
			includedParameters.add(HeaderParameterNames.CRITICAL);
		}

		return includedParameters;
	}


	/**
	 * Returns a JSON object representation of the header. All custom
	 * parameters are included if they serialise to a JSON entity and
	 * their names don't conflict with the registered ones.
	 *
	 * @return The JSON object representation of the header.
	 */
	public Map<String, Object> toJSONObject() {

		// Include custom parameters, they will be overwritten if their
		// names match specified registered ones
		Map<String, Object> o = JSONObjectUtils.newJSONObject();
		o.putAll(customParams);

		if (alg != null) {
			o.put(HeaderParameterNames.ALGORITHM, alg.toString());
		}

		if (typ != null) {
			o.put(HeaderParameterNames.TYPE, typ.toString());
		}

		if (cty != null) {
			o.put(HeaderParameterNames.CONTENT_TYPE, cty);
		}

		if (crit != null && ! crit.isEmpty()) {
			o.put(HeaderParameterNames.CRITICAL, new ArrayList<>(crit));
		}

		return o;
	}


	/**
	 * Returns a JSON string representation of the header. All custom
	 * parameters will be included if they serialise to a JSON entity and
	 * their names don't conflict with the registered ones.
	 *
	 * @return The JSON string representation of the header.
	 */
	public String toString() {

		return JSONObjectUtils.toJSONString(toJSONObject());
	}


	/**
	 * Returns a Base64URL representation of the header. If the header was
	 * parsed always returns the original Base64URL (required for JWS
	 * validation and authenticated JWE decryption).
	 *
	 * @return The original parsed Base64URL representation of the header,
	 *         or a new Base64URL representation if the header was created
	 *         from scratch.
	 */
	public Base64URL toBase64URL() {

		if (parsedBase64URL == null) {

			// Header was created from scratch, return new Base64URL
			return Base64URL.encode(toString());

		} else {

			// Header was parsed, return original Base64URL
			return parsedBase64URL;
		}
	}


	/**
	 * Parses an algorithm ({@code alg}) parameter from the specified 
	 * header JSON object. Intended for initial parsing of unsecured
	 * (plain), JWS and JWE headers.
	 *
	 * <p>The algorithm type (none, JWS or JWE) is determined by inspecting
	 * the algorithm name for "none" and the presence of an "enc"
	 * parameter.
	 *
	 * @param json The JSON object to parse. Must not be {@code null}.
	 *
	 * @return The algorithm, an instance of {@link Algorithm#NONE},
	 *         {@link JWSAlgorithm} or {@link JWEAlgorithm}. {@code null}
	 *         if not found.
	 *
	 * @throws ParseException If the {@code alg} parameter couldn't be 
	 *                        parsed.
	 */
	public static Algorithm parseAlgorithm(final Map<String, Object> json)
		throws ParseException {

		String algName = JSONObjectUtils.getString(json, HeaderParameterNames.ALGORITHM);
		
		if (algName == null) {
			throw new ParseException("Missing \"alg\" in header JSON object", 0);
		}

		// Infer algorithm type
		if (algName.equals(Algorithm.NONE.getName())) {
			// Plain
			return Algorithm.NONE;
		} else if (json.containsKey(HeaderParameterNames.ENCRYPTION_ALGORITHM)) {
			// JWE
			return JWEAlgorithm.parse(algName);
		} else {
			// JWS
			return JWSAlgorithm.parse(algName);
		}
	}


	/**
	 * Join a {@link PlainHeader}, {@link JWSHeader} or {@link JWEHeader}
	 * with an Unprotected header.
	 *
	 * @param unprotected     The Unprotected header. {@code null}
	 *                        if not applicable.
	 *
	 * @return The header.
	 *
	 * @throws ParseException If the specified Unprotected header can not be
	 *                        merged to protected header.
	 */
	public Header join(final UnprotectedHeader unprotected)
		throws ParseException {

		Map<String, Object> jsonObject = toJSONObject();
		try {
			HeaderValidation.ensureDisjoint(this, unprotected);
		} catch (IllegalHeaderException e) {
			throw new ParseException(e.getMessage(), 0);
		}
		if (unprotected != null) {
			jsonObject.putAll(unprotected.toJSONObject());
		}
		return parse(jsonObject, null);
	}


	/**
	 * Parses a {@link PlainHeader}, {@link JWSHeader} or {@link JWEHeader}
	 * from the specified JSON object.
	 *
	 * @param jsonObject The JSON object to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The header.
	 *
	 * @throws ParseException If the specified JSON object doesn't
	 *                        represent a valid header.
	 */
	public static Header parse(final Map<String, Object> jsonObject)
		throws ParseException {

		return parse(jsonObject, null);
	}


	/**
	 * Parses a {@link PlainHeader}, {@link JWSHeader} or {@link JWEHeader} 
	 * from the specified JSON object.
	 *
	 * @param jsonObject      The JSON object to parse. Must not be
	 *                        {@code null}.
	 * @param parsedBase64URL The original parsed Base64URL, {@code null}
	 *                        if not applicable.
	 *
	 * @return The header.
	 *
	 * @throws ParseException If the specified JSON object doesn't 
	 *                        represent a valid header.
	 */
	public static Header parse(final Map<String, Object> jsonObject,
				   final Base64URL parsedBase64URL)
		throws ParseException {


		String algName = JSONObjectUtils.getString(jsonObject, HeaderParameterNames.ALGORITHM);

		if (jsonObject.containsKey(HeaderParameterNames.ENCRYPTION_ALGORITHM)) {
			// JWE
			return JWEHeader.parse(jsonObject, parsedBase64URL);
		} else if (Algorithm.NONE.getName().equals(algName)) {
			// Plain
			return PlainHeader.parse(jsonObject, parsedBase64URL);
		} else if (jsonObject.containsKey(HeaderParameterNames.ALGORITHM)) {
			// JWS
			return JWSHeader.parse(jsonObject, parsedBase64URL);
		} else {
			throw new ParseException("Missing \"alg\" in header JSON object", 0);
		}
	}


	/**
	 * Parses a {@link PlainHeader}, {@link JWSHeader} or {@link JWEHeader}
	 * from the specified JSON object string.
	 *
	 * @param jsonString      The JSON object string to parse. Must not be
	 *                        {@code null}.
	 *
	 * @return The header.
	 *
	 * @throws ParseException If the specified JSON object string doesn't
	 *                        represent a valid header.
	 */
	public static Header parse(final String jsonString)
		throws ParseException {

		return parse(jsonString, null);
	}


	/**
	 * Parses a {@link PlainHeader}, {@link JWSHeader} or {@link JWEHeader}
	 * from the specified JSON object string.
	 *
	 * @param jsonString      The JSON object string to parse. Must not be
	 *                        {@code null}.
	 * @param parsedBase64URL The original parsed Base64URL, {@code null}
	 *                        if not applicable.
	 *
	 * @return The header.
	 *
	 * @throws ParseException If the specified JSON object string doesn't
	 *                        represent a valid header.
	 */
	public static Header parse(final String jsonString,
				   final Base64URL parsedBase64URL)
		throws ParseException {

		Map<String, Object> jsonObject = JSONObjectUtils.parse(jsonString, MAX_HEADER_STRING_LENGTH);

		return parse(jsonObject, parsedBase64URL);
	}


	/**
	 * Parses a {@link PlainHeader}, {@link JWSHeader} or {@link JWEHeader}
	 * from the specified Base64URL.
	 *
	 * @param base64URL The Base64URL to parse. Must not be {@code null}.
	 *
	 * @return The header.
	 *
	 * @throws ParseException If the specified Base64URL doesn't represent
	 *                        a valid header.
	 */
	public static Header parse(final Base64URL base64URL)
		throws ParseException {

		return parse(base64URL.decodeToString(), base64URL);
	}
}
==== com/nimbusds/jose/HeaderParameterNames.java ====
package com.nimbusds.jose;


import com.nimbusds.jwt.JWTClaimNames;

/**
 * JSON Web Signature (JWS) and JSON Web Encryption (JWE) header parameter
 * names.
 *
 * <p>The header parameter names defined in
 * <a href="https://datatracker.ietf.org/doc/html/rfc7515">RFC 7515</a> (JWS),
 * <a href="https://datatracker.ietf.org/doc/html/rfc7516">RFC 7516</a> (JWE)
 * and other JOSE related standards are tracked in a
 * <a href="https://www.iana.org/assignments/jose/jose.xhtml#web-signature-encryption-header-parameters">JWS
 * and JWE header parameters registry</a> administered by IANA.
 *
 * <p>Note, some header parameters here may not be present in the IANA registry
 * (yet).
 *
 * @author Nathaniel Hart
 * @author Vladimir Dzhuvinov
 * @version 2024-06-27
 */
public final class HeaderParameterNames {
	
	
	////////////////////////////////////////////////////////////////////////////////
	// Generic JWS and JWE Header Parameters
	////////////////////////////////////////////////////////////////////////////////
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.1">RFC 7515 "alg" (JWS Algorithm) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.1">RFC 7516 "alg" (JWE Algorithm) Header Parameter</a>
	 */
	public static final String ALGORITHM = "alg";
	
	
	/**
	 * Used in {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.2">RFC 7516 "enc" (Encryption Algorithm) Header Parameter</a>
	 */
	public static final String ENCRYPTION_ALGORITHM = "enc";
	
	
	/**
	 * Used in {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.3">RFC 7516 "zip" (Compression Algorithm) Header Parameter</a>
	 */
	public static final String COMPRESSION_ALGORITHM = "zip";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.2">RFC 7515 "jku" (JWK Set URL) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.4">RFC 7516 "jku" (JWK Set URL) Header Parameter</a>
	 */
	public static final String JWK_SET_URL = "jku";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.3">RFC 7515 "jwk" (JSON Web Key) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.5">RFC 7516 "jwk" (JSON Web Key) Header Parameter</a>
	 */
	public static final String JWK = "jwk";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.4">RFC 7515 "kid" (Key ID) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.6">RFC 7516 "kid" (Key ID) Header Parameter</a>
	 */
	public static final String KEY_ID = "kid";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.5">RFC 7515 "x5u" (X.509 Certificate URL) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.7">RFC 7516 "x5u" (X.509 Certificate URL) Header Parameter</a>
	 */
	public static final String X_509_CERT_URL = "x5u";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.6">RFC 7515 "x5c" (X.509 Certificate Chain) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.8">RFC 7516 "x5c" (X.509 Certificate Chain) Header Parameter</a>
	 */
	public static final String X_509_CERT_CHAIN = "x5c";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.7">RFC 7515 "x5t" (X.509 Certificate SHA-1 Thumbprint) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.9">RFC 7516 "x5t" (X.509 Certificate SHA-1 Thumbprint) Header Parameter</a>
	 */
	public static final String X_509_CERT_SHA_1_THUMBPRINT = "x5t";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.8">RFC 7515 "x5t#S256" (X.509 Certificate SHA-256 Thumbprint) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.10">RFC 7516 "x5t#S256" (X.509 Certificate SHA-256 Thumbprint) Header Parameter</a>
	 */
	public static final String X_509_CERT_SHA_256_THUMBPRINT = "x5t#S256";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.9">RFC 7515 "typ" (Type) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.11">RFC 7516 "typ" (Type) Header Parameter</a>
	 */
	public static final String TYPE = "typ";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.10">RFC 7515 "cty" (Content Type) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.12">RFC 7516 "cty" (Content Type) Header Parameter</a>
	 */
	public static final String CONTENT_TYPE = "cty";
	
	
	/**
	 * Used in {@link JWSHeader} and {@link JWEHeader}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7515#section-4.1.11">RFC 7515 "crit" (Critical) Header Parameter</a>
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7516#section-4.1.13">RFC 7516 "crit" (Critical) Header Parameter</a>
	 */
	public static final String CRITICAL = "crit";
	
	
	////////////////////////////////////////////////////////////////////////////////
	// Algorithm-Specific Header Parameters
	////////////////////////////////////////////////////////////////////////////////
	
	
	/**
	 * Used in {@link JWEHeader} with ECDH key agreement.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.6.1.1">RFC 7518 "epk" (Ephemeral Public Key) Header Parameter</a>
	 */
	public static final String EPHEMERAL_PUBLIC_KEY = "epk";

	
	/**
	 * Used in {@link JWEHeader} with ECDH key agreement.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.6.1.2">RFC 7518 "apu" (Agreement PartyUInfo) Header Parameter</a>
	 */
	public static final String AGREEMENT_PARTY_U_INFO = "apu";
	
	
	/**
	 * Used in {@link JWEHeader} with ECDH key agreement.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.6.1.3">RFC 7518 "apv" (Agreement PartyVInfo) Header Parameter</a>
	 */
	public static final String AGREEMENT_PARTY_V_INFO = "apv";
	
	
	/**
	 * Used in {@link JWEHeader} with AES GCN key encryption.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.7.1.1">RFC 7518 "iv" (Initialization Vector) Header Parameter</a>
	 */
	public static final String INITIALIZATION_VECTOR = "iv";
	
	
	/**
	 * Used in {@link JWEHeader} with AES GCN key encryption.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.7.1.2">RFC 7518 "tag" (Authentication Tag) Header Parameter</a>
	 */
	public static final String AUTHENTICATION_TAG = "tag";
	
	
	/**
	 * Used in {@link JWEHeader} with PBES2 key encryption.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.8.1.1">RFC 7518 "p2s" (PBES2 Salt Input) Header Parameter</a>
	 */
	public static final String PBES2_SALT_INPUT = "p2s";
	
	
	/**
	 * Used in {@link JWEHeader} with PBES2 key encryption.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7518#section-4.8.1.2">RFC 7518 "p2c" (PBES2 Count) Header Parameter</a>
	 */
	public static final String PBES2_COUNT = "p2c";
	
	
	/**
	 * Used in {@link JWEHeader} with ECDH-1PU key agreement.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/draft-madden-jose-ecdh-1pu-04#section-2.2.1">"skid" Header Parameter</a>
	 */
	public static final String SENDER_KEY_ID = "skid";
	
	
	////////////////////////////////////////////////////////////////////////////////
	// RFC 7797 (JWS Unencoded Payload Option) Header Parameters
	////////////////////////////////////////////////////////////////////////////////
	
	
	/**
	 * Used in {@link JWSHeader} with unencoded {@link Payload}.
	 *
	 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7797#section-3">RFC 7797 "b64" (base64url-encode payload) Header Parameter</a>
	 */
	public static final String BASE64_URL_ENCODE_PAYLOAD = "b64";


	////////////////////////////////////////////////////////////////////////////////
	// RFC 7519 (JWT) claims replicated as JWE header parameters
	////////////////////////////////////////////////////////////////////////////////

	/**
	 * Used in {@link JWEHeader} where the issuer claim is replicated as a
	 * header parameter.
	 */
	public static final String ISSUER = JWTClaimNames.ISSUER;


	/**
	 * Used in {@link JWEHeader} where the issuer claim is replicated as a
	 * header parameter.
	 */
	public static final String SUBJECT = JWTClaimNames.SUBJECT;


	/**
	 * Used in {@link JWEHeader} where the issuer claim is replicated as a
	 * header parameter.
	 */
	public static final String AUDIENCE = JWTClaimNames.AUDIENCE;
	
	
	private HeaderParameterNames() {}
}
==== com/nimbusds/jose/HeaderValidation.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd and contributors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


/**
 * JOSE header validation utility.
 */
class HeaderValidation {
	
	
	/**
	 * Ensures the parameter names in the JOSE protected header and the
	 * unprotected header are disjoint.
	 *
	 * <p>See https://datatracker.ietf.org/doc/html/rfc7515#section-7.2.1
	 *
	 * @param header            The protected header, {@code null} if
	 *                          not specified.
	 * @param unprotectedHeader The unprotected header, {@code null} if
	 *                          not specified.
	 *
	 * @throws IllegalHeaderException If both headers are specified and not
	 *                                disjoint.
	 */
	static void ensureDisjoint(final Header header, final UnprotectedHeader unprotectedHeader)
		throws IllegalHeaderException {
		
		if (header == null || unprotectedHeader == null) {
			return;
		}
		
		for (String unprotectedParamName: unprotectedHeader.getIncludedParams()) {
			if (header.getIncludedParams().contains(unprotectedParamName)) {
				throw new IllegalHeaderException("The parameters in the protected header and the unprotected header must be disjoint");
			}
		}
	}
	
	
	private HeaderValidation() {}
}
==== com/nimbusds/jose/JWEAlgorithm.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import com.nimbusds.jose.util.ArrayUtils;
import net.jcip.annotations.Immutable;


/**
 * JSON Web Encryption (JWE) algorithm name, represents the {@code alg} header 
 * parameter in JWE objects. This class is immutable.
 *
 * <p>Includes constants for the following JWE algorithm names:
 *
 * <ul>
 *     <li>{@link #RSA_OAEP_256 RSA-OAEP-256}
 *     <li>{@link #RSA_OAEP_384 RSA-OAEP-384}
 *     <li>{@link #RSA_OAEP_512 RSA-OAEP-512}
 *     <li>{@link #RSA_OAEP RSA-OAEP} (deprecated)
 *     <li>{@link #RSA1_5} (deprecated)
 *     <li>{@link #A128KW}
 *     <li>{@link #A192KW}
 *     <li>{@link #A256KW}
 *     <li>{@link #DIR dir}
 *     <li>{@link #ECDH_ES ECDH-ES}
 *     <li>{@link #ECDH_ES_A128KW ESDH-ES+A128KW}
 *     <li>{@link #ECDH_ES_A128KW ESDH-ES+A192KW}
 *     <li>{@link #ECDH_ES_A256KW ESDH-ES+A256KW}
 *     <li>{@link #ECDH_1PU ECDH-1PU}
 *     <li>{@link #ECDH_1PU_A128KW ESDH-1PU+A128KW}
 *     <li>{@link #ECDH_1PU_A128KW ESDH-1PU+A192KW}
 *     <li>{@link #ECDH_1PU_A256KW ESDH-1PU+A256KW}
 *     <li>{@link #PBES2_HS256_A128KW PBES2-HS256+A128KW}
 *     <li>{@link #PBES2_HS384_A192KW PBES2-HS256+A192KW}
 *     <li>{@link #PBES2_HS512_A256KW PBES2-HS256+A256KW}
 * </ul>
 *
 * <p>Additional JWE algorithm names can be defined using the constructors.
 *
 * @author Vladimir Dzhuvinov
 * @version 2023-09-13
 */
@Immutable
public final class JWEAlgorithm extends Algorithm {


	private static final long serialVersionUID = 1L;


	/**
	 * RSAES-PKCS1-V1_5 (RFC 3447). Use of this RSA encryption algorithm is
	 * no longer recommended, use {@link #RSA_OAEP_256} instead.
	 */
	@Deprecated
	public static final JWEAlgorithm RSA1_5 = new JWEAlgorithm("RSA1_5", Requirement.REQUIRED);


	/**
	 * RSAES using Optimal Asymmetric Encryption Padding (OAEP) (RFC 3447),
	 * with the default parameters specified by RFC 3447 in section A.2.1.
	 * Use of this encryption algorithm is no longer recommended, use
	 * {@link #RSA_OAEP_256} instead.
	 */
	@Deprecated
	public static final JWEAlgorithm RSA_OAEP = new JWEAlgorithm("RSA-OAEP", Requirement.OPTIONAL);


	/**
	 * RSAES using Optimal Asymmetric Encryption Padding (OAEP) (RFC 3447),
	 * with the SHA-256 hash function and the MGF1 with SHA-256 mask
	 * generation function.
	 */
	public static final JWEAlgorithm RSA_OAEP_256 = new JWEAlgorithm("RSA-OAEP-256", Requirement.OPTIONAL);
	
	
	/**
	 * RSAES using Optimal Asymmetric Encryption Padding (OAEP) (RFC 3447),
	 * with the SHA-512 hash function and the MGF1 with SHA-384 mask
	 * generation function.
	 */
	public static final JWEAlgorithm RSA_OAEP_384 = new JWEAlgorithm("RSA-OAEP-384", Requirement.OPTIONAL);
	
	
	/**
	 * RSAES using Optimal Asymmetric Encryption Padding (OAEP) (RFC 3447),
	 * with the SHA-512 hash function and the MGF1 with SHA-512 mask
	 * generation function.
	 */
	public static final JWEAlgorithm RSA_OAEP_512 = new JWEAlgorithm("RSA-OAEP-512", Requirement.OPTIONAL);


	/**
	 * Advanced Encryption Standard (AES) Key Wrap Algorithm (RFC 3394) 
	 * using 128 bit keys.
	 */
	public static final JWEAlgorithm A128KW = new JWEAlgorithm("A128KW", Requirement.RECOMMENDED);


	/**
	 * Advanced Encryption Standard (AES) Key Wrap Algorithm (RFC 3394)
	 * using 192 bit keys.
	 */
	public static final JWEAlgorithm A192KW = new JWEAlgorithm("A192KW", Requirement.OPTIONAL);


	/**
	 * Advanced Encryption Standard (AES) Key Wrap Algorithm (RFC 3394) 
	 * using 256 bit keys.
	 */
	public static final JWEAlgorithm A256KW = new JWEAlgorithm("A256KW", Requirement.RECOMMENDED);


	/**
	 * Direct use of a shared symmetric key as the Content Encryption Key 
	 * (CEK) for the block encryption step (rather than using the symmetric
	 * key to wrap the CEK).
	 */
	public static final JWEAlgorithm DIR = new JWEAlgorithm("dir", Requirement.RECOMMENDED);


	/**
	 * Elliptic Curve Diffie-Hellman Ephemeral Static (RFC 6090) key 
	 * agreement using the Concat KDF, as defined in section 5.8.1 of
	 * NIST.800-56A, with the agreed-upon key being used directly as the 
	 * Content Encryption Key (CEK) (rather than being used to wrap the 
	 * CEK).
	 */
	public static final JWEAlgorithm ECDH_ES = new JWEAlgorithm("ECDH-ES", Requirement.RECOMMENDED);


	/**
	 * Elliptic Curve Diffie-Hellman Ephemeral Static key agreement per
	 * "ECDH-ES", but where the agreed-upon key is used to wrap the Content
	 * Encryption Key (CEK) with the "A128KW" function (rather than being 
	 * used directly as the CEK).
	 */
	public static final JWEAlgorithm ECDH_ES_A128KW = new JWEAlgorithm("ECDH-ES+A128KW", Requirement.RECOMMENDED);


	/**
	 * Elliptic Curve Diffie-Hellman Ephemeral Static key agreement per
	 * "ECDH-ES", but where the agreed-upon key is used to wrap the Content
	 * Encryption Key (CEK) with the "A192KW" function (rather than being
	 * used directly as the CEK).
	 */
	public static final JWEAlgorithm ECDH_ES_A192KW = new JWEAlgorithm("ECDH-ES+A192KW", Requirement.OPTIONAL);


	/**
	 * Elliptic Curve Diffie-Hellman Ephemeral Static key agreement per
	 * "ECDH-ES", but where the agreed-upon key is used to wrap the Content
	 * Encryption Key (CEK) with the "A256KW" function (rather than being 
	 * used directly as the CEK).
	 */
	public static final JWEAlgorithm ECDH_ES_A256KW = new JWEAlgorithm("ECDH-ES+A256KW", Requirement.RECOMMENDED);


	/**
	 * Elliptic Curve Diffie-Hellman One-Pass Unified Model key
	 * agreement using the Concat KDF, as defined in section 5.8.1 of
	 * NIST.800-56A, with the agreed-upon key being used directly as the
	 * Content Encryption Key (CEK) (rather than being used to wrap the
	 * CEK).
	 */
	public static final JWEAlgorithm ECDH_1PU = new JWEAlgorithm("ECDH-1PU", Requirement.OPTIONAL);


	/**
	 * Elliptic Curve Diffie-Hellman One-Pass Unified Model key agreement
	 * per "ECDH-1PU", but where the agreed-upon key is used to wrap the
	 * Content Encryption Key (CEK) with the "A128KW" function (rather than
	 * being used directly as the CEK).
	 */
	public static final JWEAlgorithm ECDH_1PU_A128KW = new JWEAlgorithm("ECDH-1PU+A128KW", Requirement.OPTIONAL);


	/**
	 * Elliptic Curve Diffie-Hellman One-Pass Unified Model key agreement
	 * per "ECDH-1PU", but where the agreed-upon key is used to wrap the
	 * Content Encryption Key (CEK) with the "A192KW" function (rather than
	 * being used directly as the CEK).
	 */
	public static final JWEAlgorithm ECDH_1PU_A192KW = new JWEAlgorithm("ECDH-1PU+A192KW", Requirement.OPTIONAL);


	/**
	 * Elliptic Curve Diffie-Hellman One-Pass Unified Model key agreement
	 * per "ECDH-1PU", but where the agreed-upon key is used to wrap the
	 * Content Encryption Key (CEK) with the "A256KW" function (rather than
	 * being used directly as the CEK).
	 */
	public static final JWEAlgorithm ECDH_1PU_A256KW = new JWEAlgorithm("ECDH-1PU+A256KW", Requirement.OPTIONAL);

	
	/**
	 * AES in Galois/Counter Mode (GCM) (NIST.800-38D) 128 bit keys.
	 */
	public static final JWEAlgorithm A128GCMKW = new JWEAlgorithm("A128GCMKW", Requirement.OPTIONAL);


	/**
	 * AES in Galois/Counter Mode (GCM) (NIST.800-38D) 192 bit keys.
	 */
	public static final JWEAlgorithm A192GCMKW = new JWEAlgorithm("A192GCMKW", Requirement.OPTIONAL);


	/**
	 * AES in Galois/Counter Mode (GCM) (NIST.800-38D) 256 bit keys.
	 */
	public static final JWEAlgorithm A256GCMKW = new JWEAlgorithm("A256GCMKW", Requirement.OPTIONAL);


	/**
	 * PBES2 (RFC 2898) with HMAC SHA-256 as the PRF and AES Key Wrap
	 * (RFC 3394) using 128 bit keys for the encryption scheme.
	 */
	public static final JWEAlgorithm PBES2_HS256_A128KW = new JWEAlgorithm("PBES2-HS256+A128KW", Requirement.OPTIONAL);


	/**
	 * PBES2 (RFC 2898) with HMAC SHA-384 as the PRF and AES Key Wrap
	 * (RFC 3394) using 192 bit keys for the encryption scheme.
	 */
	public static final JWEAlgorithm PBES2_HS384_A192KW = new JWEAlgorithm("PBES2-HS384+A192KW", Requirement.OPTIONAL);


	/**
	 * PBES2 (RFC 2898) with HMAC SHA-512 as the PRF and AES Key Wrap
	 * (RFC 3394) using 256 bit keys for the encryption scheme.
	 */
	public static final JWEAlgorithm PBES2_HS512_A256KW = new JWEAlgorithm("PBES2-HS512+A256KW", Requirement.OPTIONAL);


	/**
	 * JWE algorithm family.
	 */
	public static final class Family extends AlgorithmFamily<JWEAlgorithm> {


		private static final long serialVersionUID = 1L;


		/**
		 * RSA key encryption.
		 */
		public static final Family RSA = new Family(RSA1_5, RSA_OAEP, RSA_OAEP_256, RSA_OAEP_384, RSA_OAEP_512);


		/**
		 * AES key wrap.
		 */
		public static final Family AES_KW = new Family(A128KW, A192KW, A256KW);


		/**
		 * Elliptic Curve Diffie-Hellman Ephemeral Static key
		 * agreement.
		 */
		public static final Family ECDH_ES = new Family(JWEAlgorithm.ECDH_ES, ECDH_ES_A128KW, ECDH_ES_A192KW, ECDH_ES_A256KW);

		
		/**
		 * Public key authenticated encryption with ECDH-1PU.
		 */
		public static final Family ECDH_1PU = new Family(JWEAlgorithm.ECDH_1PU, ECDH_1PU_A128KW, ECDH_1PU_A192KW, ECDH_1PU_A256KW);


		/**
		 * AES GCM key wrap.
		 */
		public static final Family AES_GCM_KW = new Family(A128GCMKW, A192GCMKW, A256GCMKW);


		/**
		 * Password-Based Cryptography Specification Version 2.0
		 */
		public static final Family PBES2 = new Family(PBES2_HS256_A128KW, PBES2_HS384_A192KW, PBES2_HS512_A256KW);
		
		
		/**
		 * Super family of all asymmetric (public / private key based)
		 * JWE algorithms.
		 */
		public static final Family ASYMMETRIC = new Family(ArrayUtils.concat(
			RSA.toArray(new JWEAlgorithm[]{}),
			ECDH_ES.toArray(new JWEAlgorithm[]{})));
		
		
		/**
		 * Super family of all symmetric (shared key based) JWE
		 * algorithms.
		 */
		public static final Family SYMMETRIC = new Family(ArrayUtils.concat(
			AES_KW.toArray(new JWEAlgorithm[]{}),
			AES_GCM_KW.toArray(new JWEAlgorithm[]{}),
			new JWEAlgorithm[]{JWEAlgorithm.DIR}));


		/***
		 * Creates a new JWE algorithm family.
		 *
		 * @param algs The JWE algorithms of the family. Must not be
		 *             {@code null}.
		 */
		public Family(final JWEAlgorithm ... algs) {
			super(algs);
		}
	}


	/**
	 * Creates a new JSON Web Encryption (JWE) algorithm.
	 *
	 * @param name The algorithm name. Must not be {@code null}.
	 * @param req  The implementation requirement, {@code null} if not 
	 *             known.
	 */
	public JWEAlgorithm(final String name, final Requirement req) {

		super(name, req);
	}


	/**
	 * Creates a new JSON Web Encryption (JWE) algorithm.
	 *
	 * @param name The algorithm name. Must not be {@code null}.
	 */
	public JWEAlgorithm(final String name) {

		super(name, null);
	}


	/**
	 * Parses a JWE algorithm from the specified string.
	 *
	 * @param s The string to parse. Must not be {@code null}.
	 *
	 * @return The JWE algorithm (matching standard algorithm constant, else
	 *         a newly created algorithm).
	 */
	public static JWEAlgorithm parse(final String s) {

		if (s.equals(RSA1_5.getName())) {
			return RSA1_5;
		} else if (s.equals(RSA_OAEP.getName())) {
			return RSA_OAEP;
		} else if (s.equals(RSA_OAEP_256.getName())) {
			return RSA_OAEP_256;
		} else if (s.equals(RSA_OAEP_384.getName())) {
			return RSA_OAEP_384;
		} else if (s.equals(RSA_OAEP_512.getName())) {
			return RSA_OAEP_512;
		} else if (s.equals(A128KW.getName())) {
			return A128KW;
		} else if (s.equals(A192KW.getName())) {
			return A192KW;
		} else if (s.equals(A256KW.getName())) {
			return A256KW;
		} else if (s.equals(DIR.getName())) {
			return DIR;
		} else if (s.equals(ECDH_ES.getName())) {
			return ECDH_ES;
		} else if (s.equals(ECDH_ES_A128KW.getName())) {
			return ECDH_ES_A128KW;
		} else if (s.equals(ECDH_ES_A192KW.getName())) {
			return ECDH_ES_A192KW;
		} else if (s.equals(ECDH_ES_A256KW.getName())) {
			return ECDH_ES_A256KW;
		} else if (s.equals(ECDH_1PU.getName())) {
			return ECDH_1PU;
		} else if (s.equals(ECDH_1PU_A128KW.getName())) {
			return ECDH_1PU_A128KW;
		} else if (s.equals(ECDH_1PU_A192KW.getName())) {
			return ECDH_1PU_A192KW;
		} else if (s.equals(ECDH_1PU_A256KW.getName())) {
			return ECDH_1PU_A256KW;
		} else if (s.equals(A128GCMKW.getName())) {
			return A128GCMKW;
		} else if (s.equals(A192GCMKW.getName())) {
			return A192GCMKW;
		} else if (s.equals(A256GCMKW.getName())) {
			return A256GCMKW;
		} else if (s.equals(PBES2_HS256_A128KW.getName())) {
			return PBES2_HS256_A128KW;
		} else if (s.equals(PBES2_HS384_A192KW.getName())) {
			return PBES2_HS384_A192KW;
		} else if (s.equals(PBES2_HS512_A256KW.getName())) {
			return PBES2_HS512_A256KW;
		} else {
			return new JWEAlgorithm(s);
		}
	}
}
==== com/nimbusds/jose/JWEHeader.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jose.util.X509CertChainUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.text.ParseException;
import java.util.*;


/**
 * JSON Web Encryption (JWE) header. This class is immutable.
 *
 * <p>Supports the following {@link #getRegisteredParameterNames registered
 * header parameters}:
 *
 * <ul>
 *     <li>alg
 *     <li>enc
 *     <li>epk
 *     <li>zip
 *     <li>jku
 *     <li>jwk
 *     <li>x5u
 *     <li>x5t
 *     <li>x5t#S256
 *     <li>x5c
 *     <li>kid
 *     <li>typ
 *     <li>cty
 *     <li>crit
 *     <li>apu
 *     <li>apv
 *     <li>p2s
 *     <li>p2c
 *     <li>iv
 *     <li>tag
 *     <li>skid
 *     <li>iss
 *     <li>sub
 *     <li>aud
 * </ul>
 *
 * <p>The header may also include {@link #getCustomParams custom
 * parameters}; these will be serialised and parsed along the registered ones.
 *
 * <p>Example header:
 *
 * <pre>
 * { 
 *   "alg" : "RSA1_5",
 *   "enc" : "A128CBC-HS256"
 * }
 * </pre>
 *
 * @author Vladimir Dzhuvinov
 * @version 2024-10-01
 */
@Immutable
public final class JWEHeader extends CommonSEHeader {


	private static final long serialVersionUID = 1L;


	/**
	 * The registered parameter names.
	 */
	private static final Set<String> REGISTERED_PARAMETER_NAMES;


	static {
		Set<String> p = new HashSet<>();

		p.add(HeaderParameterNames.ALGORITHM);
		p.add(HeaderParameterNames.ENCRYPTION_ALGORITHM);
		p.add(HeaderParameterNames.EPHEMERAL_PUBLIC_KEY);
		p.add(HeaderParameterNames.COMPRESSION_ALGORITHM);
		p.add(HeaderParameterNames.JWK_SET_URL);
		p.add(HeaderParameterNames.JWK);
		p.add(HeaderParameterNames.X_509_CERT_URL);
		p.add(HeaderParameterNames.X_509_CERT_SHA_1_THUMBPRINT);
		p.add(HeaderParameterNames.X_509_CERT_SHA_256_THUMBPRINT);
		p.add(HeaderParameterNames.X_509_CERT_CHAIN);
		p.add(HeaderParameterNames.KEY_ID);
		p.add(HeaderParameterNames.TYPE);
		p.add(HeaderParameterNames.CONTENT_TYPE);
		p.add(HeaderParameterNames.CRITICAL);
		p.add(HeaderParameterNames.AGREEMENT_PARTY_U_INFO);
		p.add(HeaderParameterNames.AGREEMENT_PARTY_V_INFO);
		p.add(HeaderParameterNames.PBES2_SALT_INPUT);
		p.add(HeaderParameterNames.PBES2_COUNT);
		p.add(HeaderParameterNames.INITIALIZATION_VECTOR);
		p.add(HeaderParameterNames.AUTHENTICATION_TAG);
		p.add(HeaderParameterNames.SENDER_KEY_ID);
		p.add(HeaderParameterNames.ISSUER);
		p.add(HeaderParameterNames.SUBJECT);
		p.add(HeaderParameterNames.AUDIENCE);
		p.add("authTag"); // non-standard (draft / pre-RFC) header, left for backwards compatibility

		REGISTERED_PARAMETER_NAMES = Collections.unmodifiableSet(p);
	}


	/**
	 * Builder for constructing JSON Web Encryption (JWE) headers.
	 *
	 * <p>Example usage:
	 *
	 * <pre>
	 * JWEHeader header = new JWEHeader.Builder(JWEAlgorithm.RSA1_5, EncryptionMethod.A128GCM)
	 *                    .contentType("text/plain")
	 *                    .customParam("exp", new Date().getTime())
	 *                    .build();
	 * </pre>
	 */
	public static class Builder {


		/**
		 * The encryption method.
		 */
		private final EncryptionMethod enc;


		/**
		 * The JWE algorithm.
		 */
		private JWEAlgorithm alg;


		/**
		 * The JOSE object type.
		 */
		private JOSEObjectType typ;


		/**
		 * The content type.
		 */
		private String cty;


		/**
		 * The critical headers.
		 */
		private Set<String> crit;


		/**
		 * Public JWK Set URL.
		 */
		private URI jku;


		/**
		 * Public JWK.
		 */
		private JWK jwk;


		/**
		 * X.509 certificate URL.
		 */
		private URI x5u;


		/**
		 * X.509 certificate SHA-1 thumbprint.
		 */
		@Deprecated
		private Base64URL x5t;


		/**
		 * X.509 certificate SHA-256 thumbprint.
		 */
		private Base64URL x5t256;


		/**
		 * The X.509 certificate chain corresponding to the key used to
		 * sign the JWS object.
		 */
		private List<Base64> x5c;


		/**
		 * Key ID.
		 */
		private String kid;

		
		/**
		 * The ephemeral public key.
		 */
		private JWK epk;
		
		
		/**
		 * The compression algorithm.
		 */
		private CompressionAlgorithm zip;
		
		
		/**
		 * The agreement PartyUInfo.
		 */
		private Base64URL apu;
		
		
		/**
		 * The agreement PartyVInfo.
		 */
		private Base64URL apv;
		
		
		/**
		 * The PBES2 salt.
		 */
		private Base64URL p2s;
		
		
		/**
		 * The PBES2 count.
		 */
		private int p2c;
		
		
		/**
		 * The initialisation vector.
		 */
		private Base64URL iv;
		
		
		/**
		 * The authentication authTag.
		 */
		private Base64URL tag;
		
		
		/**
		 * Sender key ID.
		 */
		private String skid;


		/**
		 * Issuer as replicated claim.
		 */
		private String iss;


		/**
		 * Subject as replicated claim.
		 */
		private String sub;


		/**
		 * Audience as replicated claim.
		 */
		private List<String> aud;


		/**
		 * Custom header parameters.
		 */
		private Map<String,Object> customParams;


		/**
		 * The parsed Base64URL.
		 */
		private Base64URL parsedBase64URL;


		/**
		 * Creates a new JWE header builder.
		 *
		 * @param alg The JWE algorithm ({@code alg}) parameter. Must
		 *            not be "none" or {@code null}.
		 * @param enc The encryption method. Must not be {@code null}.
		 */
		public Builder(final JWEAlgorithm alg, final EncryptionMethod enc) {

			if (alg.getName().equals(Algorithm.NONE.getName())) {
				throw new IllegalArgumentException("The JWE algorithm \"alg\" cannot be \"none\"");
			}
			this.alg = alg;

			this.enc = Objects.requireNonNull(enc);
		}


		/**
		 * Creates a new JWE header builder. This builder is intended
		 * for {@link JWEObjectJSON multi-recipient JWE}.
		 *
		 * @param enc The encryption method. Must not be {@code null}.
		 */
		public Builder(final EncryptionMethod enc) {

			this.enc = Objects.requireNonNull(enc);
		}


		/**
		 * Creates a new JWE header builder with the parameters from
		 * the specified header.
		 *
		 * @param jweHeader The JWE header to use. Must not be
		 *                  {@code null}.
		 */
		public Builder(final JWEHeader jweHeader) {

			this(jweHeader.getEncryptionMethod());

			alg = jweHeader.getAlgorithm();
			typ = jweHeader.getType();
			cty = jweHeader.getContentType();
			crit = jweHeader.getCriticalParams();
			customParams = jweHeader.getCustomParams();

			jku = jweHeader.getJWKURL();
			jwk = jweHeader.getJWK();
			x5u = jweHeader.getX509CertURL();
			x5t = jweHeader.getX509CertThumbprint();
			x5t256 = jweHeader.getX509CertSHA256Thumbprint();
			x5c = jweHeader.getX509CertChain();
			kid = jweHeader.getKeyID();

			epk = jweHeader.getEphemeralPublicKey();
			zip = jweHeader.getCompressionAlgorithm();
			apu = jweHeader.getAgreementPartyUInfo();
			apv = jweHeader.getAgreementPartyVInfo();
			p2s = jweHeader.getPBES2Salt();
			p2c = jweHeader.getPBES2Count();
			iv = jweHeader.getIV();
			tag = jweHeader.getAuthTag();

			skid = jweHeader.getSenderKeyID();

			iss = jweHeader.getIssuer();
			sub = jweHeader.getSubject();
			aud = jweHeader.getAudience();

			customParams = jweHeader.getCustomParams();
		}


		/**
		 * Sets the algorithm ({@code alg}) parameter.
		 *
		 * @param alg The alg parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder alg(final JWEAlgorithm alg) {

			this.alg = alg;
			return this;
		}


		/**
		 * Sets the type ({@code typ}) parameter.
		 *
		 * @param typ The type parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder type(final JOSEObjectType typ) {

			this.typ = typ;
			return this;
		}


		/**
		 * Sets the content type ({@code cty}) parameter.
		 *
		 * @param cty The content type parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder contentType(final String cty) {

			this.cty = cty;
			return this;
		}


		/**
		 * Sets the critical header parameters ({@code crit})
		 * parameter.
		 *
		 * @param crit The names of the critical header parameters,
		 *             empty set or {@code null} if none.
		 *
		 * @return This builder.
		 */
		public Builder criticalParams(final Set<String> crit) {

			this.crit = crit;
			return this;
		}


		/**
		 * Sets the public JSON Web Key (JWK) Set URL ({@code jku})
		 * parameter.
		 *
		 * @param jku The public JSON Web Key (JWK) Set URL parameter,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder jwkURL(final URI jku) {

			this.jku = jku;
			return this;
		}


		/**
		 * Sets the public JSON Web Key (JWK) ({@code jwk}) parameter.
		 *
		 * @param jwk The public JSON Web Key (JWK) ({@code jwk})
		 *            parameter, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder jwk(final JWK jwk) {
			
			if (jwk != null && jwk.isPrivate()) {
				throw new IllegalArgumentException("The JWK must be public");
			}

			this.jwk = jwk;
			return this;
		}


		/**
		 * Sets the X.509 certificate URL ({@code x5u}) parameter.
		 *
		 * @param x5u The X.509 certificate URL parameter, {@code null}
		 *            if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertURL(final URI x5u) {

			this.x5u = x5u;
			return this;
		}


		/**
		 * Sets the X.509 certificate SHA-1 thumbprint ({@code x5t})
		 * parameter.
		 *
		 * @param x5t The X.509 certificate SHA-1 thumbprint parameter,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		@Deprecated
		public Builder x509CertThumbprint(final Base64URL x5t) {

			this.x5t = x5t;
			return this;
		}


		/**
		 * Sets the X.509 certificate SHA-256 thumbprint
		 * ({@code x5t#s256}) parameter.
		 *
		 * @param x5t256 The X.509 certificate SHA-256 thumbprint
		 *               parameter, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertSHA256Thumbprint(final Base64URL x5t256) {

			this.x5t256 = x5t256;
			return this;
		}


		/**
		 * Sets the X.509 certificate chain parameter ({@code x5c})
		 * corresponding to the key used to sign the JWS object.
		 *
		 * @param x5c The X.509 certificate chain parameter,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertChain(final List<Base64> x5c) {

			this.x5c = x5c;
			return this;
		}


		/**
		 * Sets the key ID ({@code kid}) parameter.
		 *
		 * @param kid The key ID parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder keyID(final String kid) {

			this.kid = kid;
			return this;
		}


		/**
		 * Sets the Ephemeral Public Key ({@code epk}) parameter.
		 *
		 * @param epk The Ephemeral Public Key parameter, {@code null}
		 *            if not specified.
		 *
		 * @return This builder.
		 */
		public Builder ephemeralPublicKey(final JWK epk) {

			this.epk = epk;
			return this;
		}


		/**
		 * Sets the compression algorithm ({@code zip}) parameter.
		 *
		 * @param zip The compression algorithm parameter, {@code null}
		 *            if not specified.
		 *
		 * @return This builder.
		 */
		public Builder compressionAlgorithm(final CompressionAlgorithm zip) {

			this.zip = zip;
			return this;
		}


		/**
		 * Sets the agreement PartyUInfo ({@code apu}) parameter.
		 *
		 * @param apu The agreement PartyUInfo parameter, {@code null}
		 *            if not specified.
		 *
		 * @return This builder.
		 */
		public Builder agreementPartyUInfo(final Base64URL apu) {

			this.apu = apu;
			return this;
		}


		/**
		 * Sets the agreement PartyVInfo ({@code apv}) parameter.
		 *
		 * @param apv The agreement PartyVInfo parameter, {@code null}
		 *            if not specified.
		 *
		 * @return This builder.
		 */
		public Builder agreementPartyVInfo(final Base64URL apv) {

			this.apv = apv;
			return this;
		}


		/**
		 * Sets the PBES2 salt ({@code p2s}) parameter.
		 *
		 * @param p2s The PBES2 salt parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder pbes2Salt(final Base64URL p2s) {

			this.p2s = p2s;
			return this;
		}


		/**
		 * Sets the PBES2 count ({@code p2c}) parameter.
		 *
		 * @param p2c The PBES2 count parameter, zero if not specified.
		 *            Must not be negative.
		 *
		 * @return This builder.
		 */
		public Builder pbes2Count(final int p2c) {

			if (p2c < 0)
				throw new IllegalArgumentException("The PBES2 count parameter must not be negative");

			this.p2c = p2c;
			return this;
		}


		/**
		 * Sets the initialisation vector ({@code iv}) parameter.
		 *
		 * @param iv The initialisation vector, {@code null} if not
		 *           specified.
		 *
		 * @return This builder.
		 */
		public Builder iv(final Base64URL iv) {

			this.iv = iv;
			return this;
		}

		
		/**
		 * Sets the sender key ID ({@code skid}) parameter.
		 *
		 * @param skid The sender Key ID parameter, {@code null} if not
		 *             specified.
		 *
		 * @return This builder.
		 */
		public Builder senderKeyID(final String skid) {

			this.skid = skid;
			return this;
		}


		/**
		 * Sets the issuer ({@code iss}) parameter as a replicated
		 * claim.
		 *
		 * @param iss The issuer, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder issuer(final String iss) {

			this.iss = iss;
			return this;
		}


		/**
		 * Sets the subject ({@code sub}) parameter as a replicated
		 * claim.
		 *
		 * @param sub The subject, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder subject(final String sub) {

			this.sub = sub;
			return this;
		}


		/**
		 * Sets the audience ({@code aud}) parameter as a replicated
		 * claim.
		 *
		 * @param aud The audience, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder audience(final List<String> aud) {

			this.aud = aud;
			return this;
		}


		/**
		 * Sets the authentication tag ({@code tag}) parameter.
		 *
		 * @param tag The authentication tag, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder authTag(final Base64URL tag) {

			this.tag = tag;
			return this;
		}

		
		/**
		 * Sets a custom (non-registered) parameter.
		 *
		 * @param name  The name of the custom parameter. Must not
		 *              match a registered parameter name and must not
		 *              be {@code null}.
		 * @param value The value of the custom parameter, should map
		 *              to a valid JSON entity, {@code null} if not
		 *              specified.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the specified parameter
		 *                                  name matches a registered
		 *                                  parameter name.
		 */
		public Builder customParam(final String name, final Object value) {

			if (getRegisteredParameterNames().contains(name)) {
				throw new IllegalArgumentException("The parameter name \"" + name + "\" matches a registered name");
			}

			if (customParams == null) {
				customParams = new HashMap<>();
			}

			customParams.put(name, value);

			return this;
		}


		/**
		 * Sets the custom (non-registered) parameters. The values must
		 * be serialisable to a JSON entity, otherwise will be ignored.
		 *
		 * @param customParameters The custom parameters, empty map or
		 *                         {@code null} if none.
		 *
		 * @return This builder.
		 */
		public Builder customParams(final Map<String, Object> customParameters) {

			this.customParams = customParameters;
			return this;
		}


		/**
		 * Sets the parsed Base64URL.
		 *
		 * @param base64URL The parsed Base64URL, {@code null} if the
		 *                  header is created from scratch.
		 *
		 * @return This builder.
		 */
		public Builder parsedBase64URL(final Base64URL base64URL) {

			this.parsedBase64URL = base64URL;
			return this;
		}


		/**
		 * Builds a new JWE header.
		 *
		 * @return The JWE header.
		 */
		public JWEHeader build() {

			return new JWEHeader(
				alg, enc, typ, cty, crit,
				jku, jwk, x5u, x5t, x5t256, x5c, kid,
				epk, zip, apu, apv, p2s, p2c,
				iv, tag, skid,
				iss, sub, aud,
				customParams, parsedBase64URL);
		}
	}


	/**
	 * The encryption method ({@code enc}) parameter.
	 */
	private final EncryptionMethod enc;


	/**
	 * The ephemeral public key ({@code epk}) parameter.
	 */
	private final JWK epk;


	/**
	 * The compression algorithm ({@code zip}) parameter.
	 */
	private final CompressionAlgorithm zip;


	/**
	 * The agreement PartyUInfo ({@code apu}) parameter.
	 */
	private final Base64URL apu;
	
	
	/**
	 * The agreement PartyVInfo ({@code apv}) parameter.
	 */
	private final Base64URL apv;


	/**
	 * The PBES2 salt ({@code p2s}) parameter.
	 */
	private final Base64URL p2s;


	/**
	 * The PBES2 count ({@code p2c}) parameter.
	 */
	private final int p2c;


	/**
	 * The initialisation vector ({@code iv}) parameter.
	 */
	private final Base64URL iv;


	/**
	 * The authentication tag ({@code tag}) parameter.
	 */
	private final Base64URL tag;

	
	/**
	 * The sender key ID ({@code skid}) parameter.
	 */
	private final String skid;


	/**
	 * The issuer ({@code iss}) claim parameter.
	 */
	private final String iss;


	/**
	 * The subject ({@code sub}) claim parameter.
	 */
	private final String sub;


	/**
	 * The audience ({@code aud}) claim parameter.
	 */
	private final List<String> aud;

	
	/**
	 * Creates a new minimal JSON Web Encryption (JWE) header.
	 *
	 * @param enc The encryption method parameter. Must not be
	 *            {@code null}.
	 */
	public JWEHeader(final EncryptionMethod enc) {

		this(
			null, enc,
			null, null, null, null, null, null, null, null, null, null,
			null, null, null, null, null, 0,
			null, null,
			null, null, null,
			null, null, null);
	}


	/**
	 * Creates a new minimal JSON Web Encryption (JWE) header.
	 *
	 * <p>Note: Use {@link PlainHeader} to create a header with algorithm
	 * {@link Algorithm#NONE none}.
	 *
	 * @param alg The JWE algorithm parameter. Must not be "none" or
	 *            {@code null}.
	 * @param enc The encryption method parameter. Must not be
	 *            {@code null}.
	 */
	public JWEHeader(final JWEAlgorithm alg, final EncryptionMethod enc) {

		this(
			alg, enc,
			null, null, null, null, null, null, null, null, null, null,
			null, null, null, null, null, 0,
			null, null,
			null, null, null,
			null, null, null);
	}


	/**
	 * Creates a new JSON Web Encryption (JWE) header.
	 *
	 * <p>Note: Use {@link PlainHeader} to create a header with algorithm
	 * {@link Algorithm#NONE none}.
	 *
	 * @param alg             The JWE algorithm ({@code alg}) parameter.
	 *                        {@code null} if not specified.
	 * @param enc             The encryption method parameter. Must not be
	 *                        {@code null}.
	 * @param typ             The type ({@code typ}) parameter,
	 *                        {@code null} if not specified.
	 * @param cty             The content type ({@code cty}) parameter,
	 *                        {@code null} if not specified.
	 * @param crit            The names of the critical header
	 *                        ({@code crit}) parameters, empty set or
	 *                        {@code null} if none.
	 * @param jku             The JSON Web Key (JWK) Set URL ({@code jku})
	 *                        parameter, {@code null} if not specified.
	 * @param jwk             The X.509 certificate URL ({@code jwk})
	 *                        parameter, {@code null} if not specified.
	 * @param x5u             The X.509 certificate URL parameter
	 *                        ({@code x5u}), {@code null} if not specified.
	 * @param x5t             The X.509 certificate SHA-1 thumbprint
	 *                        ({@code x5t}) parameter, {@code null} if not
	 *                        specified.
	 * @param x5t256          The X.509 certificate SHA-256 thumbprint
	 *                        ({@code x5t#S256}) parameter, {@code null} if
	 *                        not specified.
	 * @param x5c             The X.509 certificate chain ({@code x5c})
	 *                        parameter, {@code null} if not specified.
	 * @param kid             The key ID ({@code kid}) parameter,
	 *                        {@code null} if not specified.
	 * @param epk             The Ephemeral Public Key ({@code epk})
	 *                        parameter, {@code null} if not specified.
	 * @param zip             The compression algorithm ({@code zip})
	 *                        parameter, {@code null} if not specified.
	 * @param apu             The agreement PartyUInfo ({@code apu})
	 *                        parameter, {@code null} if not specified.
	 * @param apv             The agreement PartyVInfo ({@code apv})
	 *                        parameter, {@code null} if not specified.
	 * @param p2s             The PBES2 salt ({@code p2s}) parameter,
	 *                        {@code null} if not specified.
	 * @param p2c             The PBES2 count ({@code p2c}) parameter, zero
	 *                        if not specified. Must not be negative.
	 * @param iv              The initialisation vector ({@code iv})
	 *                        parameter, {@code null} if not specified.
	 * @param tag             The authentication tag ({@code tag})
	 *                        parameter, {@code null} if not specified.
	 * @param skid            The sender key ID ({@code skid}) parameter,
	 *                        {@code null} if not specified.
	 * @param customParams    The custom parameters, empty map or
	 *                        {@code null} if none.
	 * @param parsedBase64URL The parsed Base64URL, {@code null} if the
	 *                        header is created from scratch.
	 */
	@Deprecated
	public JWEHeader(final Algorithm alg,
			 final EncryptionMethod enc,
			 final JOSEObjectType typ,
			 final String cty,
			 final Set<String> crit,
			 final URI jku,
			 final JWK jwk,
			 final URI x5u,
			 final Base64URL x5t,
			 final Base64URL x5t256,
			 final List<Base64> x5c,
			 final String kid,
			 final JWK epk,
			 final CompressionAlgorithm zip,
			 final Base64URL apu,
			 final Base64URL apv,
			 final Base64URL p2s,
			 final int p2c,
			 final Base64URL iv,
			 final Base64URL tag,
			 final String skid,
			 final Map<String,Object> customParams,
			 final Base64URL parsedBase64URL) {

		this(alg, enc, typ, cty, crit, jku, jwk, x5u, x5t, x5t256, x5c, kid, epk, zip,
			apu, apv, p2s, p2c, iv, tag, skid,
			null, null, null,
			customParams, parsedBase64URL);
	}


	/**
	 * Creates a new JSON Web Encryption (JWE) header.
	 *
	 * <p>Note: Use {@link PlainHeader} to create a header with algorithm
	 * {@link Algorithm#NONE none}.
	 *
	 * @param alg             The JWE algorithm ({@code alg}) parameter.
	 *                        {@code null} if not specified.
	 * @param enc             The encryption method parameter. Must not be
	 *                        {@code null}.
	 * @param typ             The type ({@code typ}) parameter,
	 *                        {@code null} if not specified.
	 * @param cty             The content type ({@code cty}) parameter,
	 *                        {@code null} if not specified.
	 * @param crit            The names of the critical header
	 *                        ({@code crit}) parameters, empty set or
	 *                        {@code null} if none.
	 * @param jku             The JSON Web Key (JWK) Set URL ({@code jku})
	 *                        parameter, {@code null} if not specified.
	 * @param jwk             The X.509 certificate URL ({@code jwk})
	 *                        parameter, {@code null} if not specified.
	 * @param x5u             The X.509 certificate URL parameter
	 *                        ({@code x5u}), {@code null} if not specified.
	 * @param x5t             The X.509 certificate SHA-1 thumbprint
	 *                        ({@code x5t}) parameter, {@code null} if not
	 *                        specified.
	 * @param x5t256          The X.509 certificate SHA-256 thumbprint
	 *                        ({@code x5t#S256}) parameter, {@code null} if
	 *                        not specified.
	 * @param x5c             The X.509 certificate chain ({@code x5c})
	 *                        parameter, {@code null} if not specified.
	 * @param kid             The key ID ({@code kid}) parameter,
	 *                        {@code null} if not specified.
	 * @param epk             The Ephemeral Public Key ({@code epk})
	 *                        parameter, {@code null} if not specified.
	 * @param zip             The compression algorithm ({@code zip})
	 *                        parameter, {@code null} if not specified.
	 * @param apu             The agreement PartyUInfo ({@code apu})
	 *                        parameter, {@code null} if not specified.
	 * @param apv             The agreement PartyVInfo ({@code apv})
	 *                        parameter, {@code null} if not specified.
	 * @param p2s             The PBES2 salt ({@code p2s}) parameter,
	 *                        {@code null} if not specified.
	 * @param p2c             The PBES2 count ({@code p2c}) parameter, zero
	 *                        if not specified. Must not be negative.
	 * @param iv              The initialisation vector ({@code iv})
	 *                        parameter, {@code null} if not specified.
	 * @param tag             The authentication tag ({@code tag})
	 *                        parameter, {@code null} if not specified.
	 * @param skid            The sender key ID ({@code skid}) parameter,
	 *                        {@code null} if not specified.
	 * @param iss             The issuer ({@code iss}) parameter as a
	 *                        replicated claim, {@code null} if not
	 *                        specified.
	 * @param sub             The subject ({@code sub}) parameter as a
	 *                        replicated claim, {@code null} if not
	 *                        specified.
	 * @param aud             The audience ({@code aud}) parameter as a
	 *                        replicated claim, {@code null} if not
	 *                        specified.
	 * @param customParams    The custom parameters, empty map or
	 *                        {@code null} if none.
	 * @param parsedBase64URL The parsed Base64URL, {@code null} if the
	 *                        header is created from scratch.
	 */
	public JWEHeader(final Algorithm alg,
			 final EncryptionMethod enc,
			 final JOSEObjectType typ,
			 final String cty,
			 final Set<String> crit,
			 final URI jku,
			 final JWK jwk,
			 final URI x5u,
			 final Base64URL x5t,
			 final Base64URL x5t256,
			 final List<Base64> x5c,
			 final String kid,
			 final JWK epk,
			 final CompressionAlgorithm zip,
			 final Base64URL apu,
			 final Base64URL apv,
			 final Base64URL p2s,
			 final int p2c,
			 final Base64URL iv,
			 final Base64URL tag,
			 final String skid,
			 final String iss,
			 final String sub,
			 final List<String> aud,
			 final Map<String,Object> customParams,
			 final Base64URL parsedBase64URL) {

		super(alg, typ, cty, crit, jku, jwk, x5u, x5t, x5t256, x5c, kid, customParams, parsedBase64URL);

		if (alg != null && alg.getName().equals(Algorithm.NONE.getName())) {
			throw new IllegalArgumentException("The JWE algorithm cannot be \"none\"");
		}

		if (epk != null && epk.isPrivate()) {
			throw new IllegalArgumentException("Ephemeral public key should not be a private key");
		}

		this.enc = Objects.requireNonNull(enc);

		this.epk = epk;
		this.zip = zip;
		this.apu = apu;
		this.apv = apv;
		this.p2s = p2s;
		this.p2c = p2c;
		this.iv = iv;
		this.tag = tag;
		this.skid = skid;

		this.iss = iss;
		this.sub = sub;
		this.aud = aud;
	}


	/**
	 * Deep copy constructor.
	 *
	 * @param jweHeader The JWE header to copy. Must not be {@code null}.
	 */
	public JWEHeader(final JWEHeader jweHeader) {

		this(
			jweHeader.getAlgorithm(),
			jweHeader.getEncryptionMethod(),
			jweHeader.getType(),
			jweHeader.getContentType(),
			jweHeader.getCriticalParams(),
			jweHeader.getJWKURL(),
			jweHeader.getJWK(),
			jweHeader.getX509CertURL(),
			jweHeader.getX509CertThumbprint(),
			jweHeader.getX509CertSHA256Thumbprint(),
			jweHeader.getX509CertChain(),
			jweHeader.getKeyID(),
			jweHeader.getEphemeralPublicKey(),
			jweHeader.getCompressionAlgorithm(),
			jweHeader.getAgreementPartyUInfo(),
			jweHeader.getAgreementPartyVInfo(),
			jweHeader.getPBES2Salt(),
			jweHeader.getPBES2Count(),
			jweHeader.getIV(),
			jweHeader.getAuthTag(),
			jweHeader.getSenderKeyID(),
			jweHeader.getIssuer(),
			jweHeader.getSubject(),
			jweHeader.getAudience(),
			jweHeader.getCustomParams(),
			jweHeader.getParsedBase64URL()
		);
	}


	/**
	 * Gets the registered parameter names for JWE headers.
	 *
	 * @return The registered parameter names, as an unmodifiable set.
	 */
	public static Set<String> getRegisteredParameterNames() {

		return REGISTERED_PARAMETER_NAMES;
	}


	/**
	 * Gets the algorithm ({@code alg}) parameter.
	 *
	 * @return The algorithm parameter.
	 */
	@Override
	public JWEAlgorithm getAlgorithm() {

		return (JWEAlgorithm)super.getAlgorithm();
	}


	/**
	 * Gets the encryption method ({@code enc}) parameter.
	 *
	 * @return The encryption method parameter.
	 */
	public EncryptionMethod getEncryptionMethod() {

		return enc;
	}


	/**
	 * Gets the Ephemeral Public Key ({@code epk}) parameter.
	 *
	 * @return The Ephemeral Public Key parameter, {@code null} if not
	 *         specified.
	 */
	public JWK getEphemeralPublicKey() {

		return epk;
	}


	/**
	 * Gets the compression algorithm ({@code zip}) parameter.
	 *
	 * @return The compression algorithm parameter, {@code null} if not
	 *         specified.
	 */
	public CompressionAlgorithm getCompressionAlgorithm() {

		return zip;
	}


	/**
	 * Gets the agreement PartyUInfo ({@code apu}) parameter.
	 *
	 * @return The agreement PartyUInfo parameter, {@code null} if not
	 *         specified.
	 */
	public Base64URL getAgreementPartyUInfo() {

		return apu;
	}


	/**
	 * Gets the agreement PartyVInfo ({@code apv}) parameter.
	 *
	 * @return The agreement PartyVInfo parameter, {@code null} if not
	 *         specified.
	 */
	public Base64URL getAgreementPartyVInfo() {

		return apv;
	}


	/**
	 * Gets the PBES2 salt ({@code p2s}) parameter.
	 *
	 * @return The PBES2 salt parameter, {@code null} if not specified.
	 */
	public Base64URL getPBES2Salt() {

		return p2s;
	}


	/**
	 * Gets the PBES2 count ({@code p2c}) parameter.
	 *
	 * @return The PBES2 count parameter, zero if not specified.
	 */
	public int getPBES2Count() {

		return p2c;
	}


	/**
	 * Gets the initialisation vector ({@code iv}) parameter.
	 *
	 * @return The initialisation vector, {@code null} if not specified.
	 */
	public Base64URL getIV() {

		return iv;
	}


	/**
	 * Gets the authentication tag ({@code tag}) parameter.
	 *
	 * @return The authentication tag, {@code null} if not specified.
	 */
	public Base64URL getAuthTag() {

		return tag;
	}
	
	
	/**
	 * Gets the sender key ID ({@code skid}) parameter.
	 *
	 * @return The sender key ID, {@code null} if not specified.
	 */
	public String getSenderKeyID() {

		return skid;
	}


	/**
	 * Gets the issuer ({@code iss}) claim as a parameter.
	 *
	 * @return The issuer claim, {@code null} if not specified.
	 */
	public String getIssuer() {

		return iss;
	}


	/**
	 * Gets the subject ({@code sub}) claim as a parameter.
	 *
	 * @return The subject claim, {@code null} if not specified.
	 */
	public String getSubject() {

		return sub;
	}


	/**
	 * Gets the audience ({@code aud}) claim as a parameter.
	 *
	 * @return The audience claim, empty list if not specified.
	 */
	public List<String> getAudience() {

		if (aud == null) {
			return Collections.emptyList();
		}

		return aud;
	}
	

	@Override
	public Set<String> getIncludedParams() {

		Set<String> includedParameters = super.getIncludedParams();

		if (enc != null) {
			includedParameters.add(HeaderParameterNames.ENCRYPTION_ALGORITHM);
		}

		if (epk != null) {
			includedParameters.add(HeaderParameterNames.EPHEMERAL_PUBLIC_KEY);
		}

		if (zip != null) {
			includedParameters.add(HeaderParameterNames.COMPRESSION_ALGORITHM);
		}

		if (apu != null) {
			includedParameters.add(HeaderParameterNames.AGREEMENT_PARTY_U_INFO);
		}
		
		if (apv != null) {
			includedParameters.add(HeaderParameterNames.AGREEMENT_PARTY_V_INFO);
		}

		if (p2s != null) {
			includedParameters.add(HeaderParameterNames.PBES2_SALT_INPUT);
		}

		if (p2c > 0) {
			includedParameters.add(HeaderParameterNames.PBES2_COUNT);
		}

		if (iv != null) {
			includedParameters.add(HeaderParameterNames.INITIALIZATION_VECTOR);
		}

		if (tag != null) {
			includedParameters.add(HeaderParameterNames.AUTHENTICATION_TAG);
		}

		if (skid != null) {
			includedParameters.add(HeaderParameterNames.SENDER_KEY_ID);
		}

		if (iss != null) {
			includedParameters.add(HeaderParameterNames.ISSUER);
		}

		if (sub != null) {
			includedParameters.add(HeaderParameterNames.SUBJECT);
		}

		if (aud != null) {
			includedParameters.add(HeaderParameterNames.AUDIENCE);
		}

		return includedParameters;
	}


	@Override
	public Map<String, Object> toJSONObject() {

		Map<String, Object> o = super.toJSONObject();

		if (enc != null) {
			o.put(HeaderParameterNames.ENCRYPTION_ALGORITHM, enc.toString());
		}

		if (epk != null) {
			o.put(HeaderParameterNames.EPHEMERAL_PUBLIC_KEY, epk.toJSONObject());
		}

		if (zip != null) {
			o.put(HeaderParameterNames.COMPRESSION_ALGORITHM, zip.toString());
		}

		if (apu != null) {
			o.put(HeaderParameterNames.AGREEMENT_PARTY_U_INFO, apu.toString());
		}
		
		if (apv != null) {
			o.put(HeaderParameterNames.AGREEMENT_PARTY_V_INFO, apv.toString());
		}

		if (p2s != null) {
			o.put(HeaderParameterNames.PBES2_SALT_INPUT, p2s.toString());
		}

		if (p2c > 0) {
			o.put(HeaderParameterNames.PBES2_COUNT, p2c);
		}

		if (iv != null) {
			o.put(HeaderParameterNames.INITIALIZATION_VECTOR, iv.toString());
		}

		if (tag != null) {
			o.put(HeaderParameterNames.AUTHENTICATION_TAG, tag.toString());
		}

		if (skid != null) {
			o.put(HeaderParameterNames.SENDER_KEY_ID, skid);
		}

		if (iss != null) {
			o.put(HeaderParameterNames.ISSUER, iss);
		}

		if (sub != null) {
			o.put(HeaderParameterNames.SUBJECT, sub);
		}

		if (aud != null) {
			if (aud.size() == 1) {
				o.put(HeaderParameterNames.AUDIENCE, aud.get(0));
			} else if (!aud.isEmpty()) {
				o.put(HeaderParameterNames.AUDIENCE, aud);
			}
		}

		return o;
	}


	/**
	 * Parses an encryption method ({@code enc}) parameter from the 
	 * specified JWE header JSON object.
	 *
	 * @param json The JSON object to parse. Must not be {@code null}.
	 *
	 * @return The encryption method.
	 *
	 * @throws ParseException If the {@code enc} parameter couldn't be 
	 *                        parsed.
	 */
	private static EncryptionMethod parseEncryptionMethod(final Map<String, Object> json)
		throws ParseException {

		return EncryptionMethod.parse(JSONObjectUtils.getString(json, HeaderParameterNames.ENCRYPTION_ALGORITHM));
	}


	/**
	 * Parses a JWE header from the specified JSON object.
	 *
	 * @param jsonObject The JSON object to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The JWE header.
	 *
	 * @throws ParseException If the specified JSON object doesn't
	 *                        represent a valid JWE header.
	 */
	public static JWEHeader parse(final Map<String, Object> jsonObject)
		throws ParseException {

		return parse(jsonObject, null);
	}


	/**
	 * Parses a JWE header from the specified JSON object.
	 *
	 * @param jsonObject      The JSON object to parse. Must not be
	 *                        {@code null}.
	 * @param parsedBase64URL The original parsed Base64URL, {@code null}
	 *                        if not applicable.
	 *
	 * @return The JWE header.
	 *
	 * @throws ParseException If the specified JSON object doesn't 
	 *                        represent a valid JWE header.
	 */
	public static JWEHeader parse(final Map<String, Object> jsonObject,
				      final Base64URL parsedBase64URL)
		throws ParseException {

		// Get the "enc" parameter
		EncryptionMethod enc = parseEncryptionMethod(jsonObject);

		JWEHeader.Builder header = new Builder(enc).parsedBase64URL(parsedBase64URL);

		// Parse optional + custom parameters
		for(final String name: jsonObject.keySet()) {

			if(HeaderParameterNames.ALGORITHM.equals(name)) {
				header = header.alg(JWEAlgorithm.parse(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.ENCRYPTION_ALGORITHM.equals(name)) {
				// skip
			} else if(HeaderParameterNames.TYPE.equals(name)) {
				String typValue = JSONObjectUtils.getString(jsonObject, name);
				if (typValue != null) {
					header = header.type(new JOSEObjectType(typValue));
				}
			} else if(HeaderParameterNames.CONTENT_TYPE.equals(name)) {
				header = header.contentType(JSONObjectUtils.getString(jsonObject, name));
			} else if(HeaderParameterNames.CRITICAL.equals(name)) {
				List<String> critValues = JSONObjectUtils.getStringList(jsonObject, name);
				if (critValues != null) {
					header = header.criticalParams(new HashSet<>(critValues));
				}
			} else if(HeaderParameterNames.JWK_SET_URL.equals(name)) {
				header = header.jwkURL(JSONObjectUtils.getURI(jsonObject, name));
			} else if(HeaderParameterNames.JWK.equals(name)) {
				header = header.jwk(CommonSEHeader.parsePublicJWK(JSONObjectUtils.getJSONObject(jsonObject, name)));
			} else if(HeaderParameterNames.X_509_CERT_URL.equals(name)) {
				header = header.x509CertURL(JSONObjectUtils.getURI(jsonObject, name));
			} else if(HeaderParameterNames.X_509_CERT_SHA_1_THUMBPRINT.equals(name)) {
				header = header.x509CertThumbprint(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.X_509_CERT_SHA_256_THUMBPRINT.equals(name)) {
				header = header.x509CertSHA256Thumbprint(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.X_509_CERT_CHAIN.equals(name)) {
				header = header.x509CertChain(X509CertChainUtils.toBase64List(JSONObjectUtils.getJSONArray(jsonObject, name)));
			} else if(HeaderParameterNames.KEY_ID.equals(name)) {
				header = header.keyID(JSONObjectUtils.getString(jsonObject, name));
			} else if(HeaderParameterNames.EPHEMERAL_PUBLIC_KEY.equals(name)) {
				header = header.ephemeralPublicKey(JWK.parse(JSONObjectUtils.getJSONObject(jsonObject, name)));
			} else if(HeaderParameterNames.COMPRESSION_ALGORITHM.equals(name)) {
				String zipValue = JSONObjectUtils.getString(jsonObject, name);
				if (zipValue != null) {
					header = header.compressionAlgorithm(new CompressionAlgorithm(zipValue));
				}
			} else if(HeaderParameterNames.AGREEMENT_PARTY_U_INFO.equals(name)) {
				header = header.agreementPartyUInfo(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.AGREEMENT_PARTY_V_INFO.equals(name)) {
				header = header.agreementPartyVInfo(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.PBES2_SALT_INPUT.equals(name)) {
				header = header.pbes2Salt(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.PBES2_COUNT.equals(name)) {
				header = header.pbes2Count(JSONObjectUtils.getInt(jsonObject, name));
			} else if(HeaderParameterNames.INITIALIZATION_VECTOR.equals(name)) {
				header = header.iv(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.AUTHENTICATION_TAG.equals(name)) {
				header = header.authTag(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.SENDER_KEY_ID.equals(name)) {
				header = header.senderKeyID(JSONObjectUtils.getString(jsonObject, name));
			} else if(HeaderParameterNames.ISSUER.equals(name)) {
				header = header.issuer(JSONObjectUtils.getString(jsonObject, name));
			} else if (HeaderParameterNames.SUBJECT.equals(name)) {
				header = header.subject(JSONObjectUtils.getString(jsonObject, name));
			} else if (HeaderParameterNames.AUDIENCE.equals(name)) {
				if (jsonObject.get(name) instanceof String) {
					header = header.audience(Collections.singletonList(JSONObjectUtils.getString(jsonObject, name)));
				} else {
					header = header.audience(JSONObjectUtils.getStringList(jsonObject, name));
				}
			} else {
				header = header.customParam(name, jsonObject.get(name));
			}
		}

		return header.build();
	}


	/**
	 * Parses a JWE header from the specified JSON object string.
	 *
	 * @param jsonString The JSON object string to parse. Must not be {@code null}.
	 *
	 * @return The JWE header.
	 *
	 * @throws ParseException If the specified JSON object string doesn't 
	 *                        represent a valid JWE header.
	 */
	public static JWEHeader parse(final String jsonString)
		throws ParseException {

		return parse(JSONObjectUtils.parse(jsonString), null);
	}


	/**
	 * Parses a JWE header from the specified JSON object string.
	 *
	 * @param jsonString      The JSON string to parse. Must not be
	 *                        {@code null}.
	 * @param parsedBase64URL The original parsed Base64URL, {@code null}
	 *                        if not applicable.
	 *
	 * @return The JWE header.
	 *
	 * @throws ParseException If the specified JSON object string doesn't
	 *                        represent a valid JWE header.
	 */
	public static JWEHeader parse(final String jsonString,
				      final Base64URL parsedBase64URL)
		throws ParseException {

		return parse(JSONObjectUtils.parse(jsonString, MAX_HEADER_STRING_LENGTH), parsedBase64URL);
	}


	/**
	 * Parses a JWE header from the specified Base64URL.
	 *
	 * @param base64URL The Base64URL to parse. Must not be {@code null}.
	 *
	 * @return The JWE header.
	 *
	 * @throws ParseException If the specified Base64URL doesn't represent
	 *                        a valid JWE header.
	 */
	public static JWEHeader parse(final Base64URL base64URL)
		throws ParseException {

		return parse(base64URL.decodeToString(), base64URL);
	}
}
==== com/nimbusds/jose/JWSAlgorithm.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import com.nimbusds.jose.util.ArrayUtils;
import net.jcip.annotations.Immutable;


/**
 * JSON Web Signature (JWS) algorithm name, represents the {@code alg} header
 * parameter in JWS objects. Also used to represent integrity algorithm 
 * ({@code ia}) header parameters in JWE objects. This class is immutable.
 *
 * <p>Includes constants for the following standard JWS algorithm names:
 *
 * <ul>
 *     <li>{@link #HS256}
 *     <li>{@link #HS384}
 *     <li>{@link #HS512}
 *     <li>{@link #RS256}
 *     <li>{@link #RS384}
 *     <li>{@link #RS512}
 *     <li>{@link #ES256}
 *     <li>{@link #ES256K}
 *     <li>{@link #ES384}
 *     <li>{@link #ES512}
 *     <li>{@link #PS256}
 *     <li>{@link #PS384}
 *     <li>{@link #PS512}
 *     <li>{@link #EdDSA}
 *     <li>{@link #Ed25519}
 *     <li>{@link #Ed448}
 * </ul>
 *
 * <p>Additional JWS algorithm names can be defined using the constructors.
 *
 * @author Vladimir Dzhuvinov
 * @author Aleksei Doroganov
 * @version 2024-05-07
 */
@Immutable
public final class JWSAlgorithm extends Algorithm {


	private static final long serialVersionUID = 1L;


	/**
	 * HMAC using SHA-256 hash algorithm (required).
	 */
	public static final JWSAlgorithm HS256 = new JWSAlgorithm("HS256", Requirement.REQUIRED);


	/**
	 * HMAC using SHA-384 hash algorithm (optional).
	 */
	public static final JWSAlgorithm HS384 = new JWSAlgorithm("HS384", Requirement.OPTIONAL);


	/**
	 * HMAC using SHA-512 hash algorithm (optional).
	 */
	public static final JWSAlgorithm HS512 = new JWSAlgorithm("HS512", Requirement.OPTIONAL);


	/**
	 * RSASSA-PKCS-v1_5 using SHA-256 hash algorithm (recommended).
	 */
	public static final JWSAlgorithm RS256 = new JWSAlgorithm("RS256", Requirement.RECOMMENDED);


	/**
	 * RSASSA-PKCS-v1_5 using SHA-384 hash algorithm (optional).
	 */
	public static final JWSAlgorithm RS384 = new JWSAlgorithm("RS384", Requirement.OPTIONAL);


	/**
	 * RSASSA-PKCS-v1_5 using SHA-512 hash algorithm (optional).
	 */
	public static final JWSAlgorithm RS512 = new JWSAlgorithm("RS512", Requirement.OPTIONAL);


	/**
	 * ECDSA using P-256 (secp256r1) curve and SHA-256 hash algorithm
	 * (recommended).
	 */
	public static final JWSAlgorithm ES256 = new JWSAlgorithm("ES256", Requirement.RECOMMENDED);

	
	/**
	 * ECDSA using P-256K (secp256k1) curve and SHA-256 hash algorithm
	 * (optional).
	 */
	public static final JWSAlgorithm ES256K = new JWSAlgorithm("ES256K", Requirement.OPTIONAL);


	/**
	 * ECDSA using P-384 curve and SHA-384 hash algorithm (optional).
	 */
	public static final JWSAlgorithm ES384 = new JWSAlgorithm("ES384", Requirement.OPTIONAL);


	/**
	 * ECDSA using P-521 curve and SHA-512 hash algorithm (optional).
	 */
	public static final JWSAlgorithm ES512 = new JWSAlgorithm("ES512", Requirement.OPTIONAL);


	/**
	 * RSASSA-PSS using SHA-256 hash algorithm and MGF1 mask generation
	 * function with SHA-256 (optional).
	 */
	public static final JWSAlgorithm PS256 = new JWSAlgorithm("PS256", Requirement.OPTIONAL);


	/**
	 * RSASSA-PSS using SHA-384 hash algorithm and MGF1 mask generation
	 * function with SHA-384 (optional).
	 */
	public static final JWSAlgorithm PS384 = new JWSAlgorithm("PS384", Requirement.OPTIONAL);


	/**
	 * RSASSA-PSS using SHA-512 hash algorithm and MGF1 mask generation
	 * function with SHA-512 (optional).
	 */
	public static final JWSAlgorithm PS512 = new JWSAlgorithm("PS512", Requirement.OPTIONAL);
	
	
	/**
	 * EdDSA signature algorithms (optional).
	 */
	public static final JWSAlgorithm EdDSA = new JWSAlgorithm("EdDSA", Requirement.OPTIONAL);


	/**
	 * EdDSA signature algorithms using Ed25519 curve (optional).
	 */
	public static final JWSAlgorithm Ed25519 = new JWSAlgorithm("Ed25519", Requirement.OPTIONAL);


	/**
	 * EdDSA signature algorithms using Ed448 curve (optional).
	 */
	public static final JWSAlgorithm Ed448 = new JWSAlgorithm("Ed448", Requirement.OPTIONAL);


	/**
	 * JWS algorithm family.
	 */
	public static final class Family extends AlgorithmFamily<JWSAlgorithm> {


		private static final long serialVersionUID = 1L;


		/**
		 * HMAC using a SHA-2 hash.
		 */
		public static final Family HMAC_SHA = new Family(HS256, HS384, HS512);


		/**
		 * RSA signature (RSASSA-PKCS-v1_5 or RSASSA-PSS) using a SHA-2
		 * hash.
		 */
		public static final Family RSA = new Family(RS256, RS384, RS512, PS256, PS384, PS512);


		/**
		 * Elliptic Curve signature (ECDSA) using a SHA-2 hash.
		 */
		public static final Family EC = new Family(ES256, ES256K, ES384, ES512);
		
		
		/**
		 * Edwards Curve signature (EdDSA).
		 */
		public static final Family ED = new Family(EdDSA, Ed25519, Ed448);
		
		
		/**
		 * Super family of all digital signature based JWS algorithms.
		 */
		public static final Family SIGNATURE = new Family(ArrayUtils
			.concat(
				RSA.toArray(new JWSAlgorithm[]{}),
				EC.toArray(new JWSAlgorithm[]{}),
				ED.toArray(new JWSAlgorithm[]{})
			)
		);


		/***
		 * Creates a new JWS algorithm family.
		 *
		 * @param algs The JWS algorithms of the family. Must not be
		 *             {@code null}.
		 */
		public Family(final JWSAlgorithm ... algs) {
			super(algs);
		}
	}


	/**
	 * Creates a new JSON Web Signature (JWS) algorithm name.
	 *
	 * @param name The algorithm name. Must not be {@code null}.
	 * @param req  The implementation requirement, {@code null} if not 
	 *             known.
	 */
	public JWSAlgorithm(final String name, final Requirement req) {

		super(name, req);
	}


	/**
	 * Creates a new JSON Web Signature (JWS) algorithm name.
	 *
	 * @param name The algorithm name. Must not be {@code null}.
	 */
	public JWSAlgorithm(final String name) {

		super(name, null);
	}


	/**
	 * Parses a JWS algorithm from the specified string.
	 *
	 * @param s The string to parse. Must not be {@code null}.
	 *
	 * @return The JWS algorithm (matching standard algorithm constant, else
	 *         a newly created algorithm).
	 */
	public static JWSAlgorithm parse(final String s) {

		if (s.equals(HS256.getName())) {
			return HS256;
		} else if (s.equals(HS384.getName())) {
			return HS384;
		} else if (s.equals(HS512.getName())) {
			return HS512;
		} else if (s.equals(RS256.getName())) {
			return RS256;
		} else if (s.equals(RS384.getName())) {
			return RS384;
		} else if (s.equals(RS512.getName())) {
			return RS512;
		} else if (s.equals(ES256.getName())) {
			return ES256;
		} else if (s.equals(ES256K.getName())) {
			return ES256K;
		} else if (s.equals(ES384.getName())) {
			return ES384;
		} else if (s.equals(ES512.getName())) {
			return ES512;
		} else if (s.equals(PS256.getName())) {
			return PS256;
		} else if (s.equals(PS384.getName())) {
			return PS384;
		} else if (s.equals(PS512.getName())) {
			return PS512;
		} else if (s.equals(EdDSA.getName())) {
			return EdDSA;
		} else if (s.equals(Ed25519.getName())) {
			return Ed25519;
		} else if (s.equals(Ed448.getName())) {
			return Ed448;
		} else {
			return new JWSAlgorithm(s);
		}
	}
}
==== com/nimbusds/jose/JWSHeader.java ====
/*
 * nimbus-jose-jwt
 *
 * Copyright 2012-2016, Connect2id Ltd.
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use
 * this file except in compliance with the License. You may obtain a copy of the
 * License at
 *
 *    http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed
 * under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
 * CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */

package com.nimbusds.jose;


import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.JSONObjectUtils;
import com.nimbusds.jose.util.X509CertChainUtils;
import net.jcip.annotations.Immutable;

import java.net.URI;
import java.text.ParseException;
import java.util.*;


/**
 * JSON Web Signature (JWS) header. This class is immutable.
 *
 * <p>Supports the following {@link #getRegisteredParameterNames registered
 * header parameters}:
 *
 * <ul>
 *     <li>alg
 *     <li>jku
 *     <li>jwk
 *     <li>x5u
 *     <li>x5t
 *     <li>x5t#S256
 *     <li>x5c
 *     <li>kid
 *     <li>typ
 *     <li>cty
 *     <li>crit
 *     <li>b64
 * </ul>
 *
 * <p>The header may also include {@link #getCustomParams custom
 * parameters}; these will be serialised and parsed along the registered ones.
 *
 * <p>Example header of a JSON Web Signature (JWS) object using the 
 * {@link JWSAlgorithm#HS256 HMAC SHA-256 algorithm}:
 *
 * <pre>
 * {
 *   "alg" : "HS256"
 * }
 * </pre>
 *
 * @author Vladimir Dzhuvinov
 * @version 2024-04-20
 */
@Immutable
public final class JWSHeader extends CommonSEHeader {


	private static final long serialVersionUID = 1L;


	/**
	 * The registered parameter names.
	 */
	private static final Set<String> REGISTERED_PARAMETER_NAMES;


	static {
		Set<String> p = new HashSet<>();

		p.add(HeaderParameterNames.ALGORITHM);
		p.add(HeaderParameterNames.JWK_SET_URL);
		p.add(HeaderParameterNames.JWK);
		p.add(HeaderParameterNames.X_509_CERT_URL);
		p.add(HeaderParameterNames.X_509_CERT_SHA_1_THUMBPRINT);
		p.add(HeaderParameterNames.X_509_CERT_SHA_256_THUMBPRINT);
		p.add(HeaderParameterNames.X_509_CERT_CHAIN);
		p.add(HeaderParameterNames.KEY_ID);
		p.add(HeaderParameterNames.TYPE);
		p.add(HeaderParameterNames.CONTENT_TYPE);
		p.add(HeaderParameterNames.CRITICAL);
		p.add(HeaderParameterNames.BASE64_URL_ENCODE_PAYLOAD);

		REGISTERED_PARAMETER_NAMES = Collections.unmodifiableSet(p);
	}


	/**
	 * Builder for constructing JSON Web Signature (JWS) headers.
	 *
	 * <p>Example usage:
	 *
	 * <pre>
	 * JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
	 *                    .contentType("text/plain")
	 *                    .customParam("exp", new Date().getTime())
	 *                    .build();
	 * </pre>
	 */
	public static class Builder {


		/**
		 * The JWS algorithm.
		 */
		private final JWSAlgorithm alg;


		/**
		 * The JOSE object type.
		 */
		private JOSEObjectType typ;


		/**
		 * The content type.
		 */
		private String cty;


		/**
		 * The critical headers.
		 */
		private Set<String> crit;


		/**
		 * Public JWK Set URL.
		 */
		private URI jku;


		/**
		 * Public JWK.
		 */
		private JWK jwk;


		/**
		 * X.509 certificate URL.
		 */
		private URI x5u;


		/**
		 * X.509 certificate SHA-1 thumbprint.
		 */
		@Deprecated
		private Base64URL x5t;


		/**
		 * X.509 certificate SHA-256 thumbprint.
		 */
		private Base64URL x5t256;


		/**
		 * The X.509 certificate chain corresponding to the key used to
		 * sign the JWS object.
		 */
		private List<Base64> x5c;


		/**
		 * Key ID.
		 */
		private String kid;
		
		
		/**
		 * Base64URL encoding of the payload, the default is
		 * {@code true} for standard JWS serialisation.
		 */
		private boolean b64 = true;


		/**
		 * Custom header parameters.
		 */
		private Map<String,Object> customParams;


		/**
		 * The parsed Base64URL.
		 */
		private Base64URL parsedBase64URL;


		/**
		 * Creates a new JWS header builder.
		 *
		 * @param alg The JWS algorithm ({@code alg}) parameter. Must
		 *            not be "none" or {@code null}.
		 */
		public Builder(final JWSAlgorithm alg) {

			if (alg.getName().equals(Algorithm.NONE.getName())) {
				throw new IllegalArgumentException("The JWS algorithm \"alg\" cannot be \"none\"");
			}

			this.alg = alg;
		}


		/**
		 * Creates a new JWS header builder with the parameters from
		 * the specified header.
		 *
		 * @param jwsHeader The JWS header to use. Must not be
		 *                  {@code null}.
		 */
		public Builder(final JWSHeader jwsHeader) {

			this(jwsHeader.getAlgorithm());

			typ = jwsHeader.getType();
			cty = jwsHeader.getContentType();
			crit = jwsHeader.getCriticalParams();

			jku = jwsHeader.getJWKURL();
			jwk = jwsHeader.getJWK();
			x5u = jwsHeader.getX509CertURL();
			x5t = jwsHeader.getX509CertThumbprint();
			x5t256 = jwsHeader.getX509CertSHA256Thumbprint();
			x5c = jwsHeader.getX509CertChain();
			kid = jwsHeader.getKeyID();
			b64 = jwsHeader.isBase64URLEncodePayload();
			customParams = jwsHeader.getCustomParams();
		}


		/**
		 * Sets the type ({@code typ}) parameter.
		 *
		 * @param typ The type parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder type(final JOSEObjectType typ) {

			this.typ = typ;
			return this;
		}


		/**
		 * Sets the content type ({@code cty}) parameter.
		 *
		 * @param cty The content type parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder contentType(final String cty) {

			this.cty = cty;
			return this;
		}


		/**
		 * Sets the critical header parameters ({@code crit})
		 * parameter.
		 *
		 * @param crit The names of the critical header parameters,
		 *             empty set or {@code null} if none.
		 *
		 * @return This builder.
		 */
		public Builder criticalParams(final Set<String> crit) {

			this.crit = crit;
			return this;
		}


		/**
		 * Sets the public JSON Web Key (JWK) Set URL ({@code jku})
		 * parameter.
		 *
		 * @param jku The public JSON Web Key (JWK) Set URL parameter,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder jwkURL(final URI jku) {

			this.jku = jku;
			return this;
		}


		/**
		 * Sets the public JSON Web Key (JWK) ({@code jwk}) parameter.
		 *
		 * @param jwk The public JSON Web Key (JWK) ({@code jwk})
		 *            parameter, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder jwk(final JWK jwk) {

			if (jwk != null && jwk.isPrivate()) {
				throw new IllegalArgumentException("The JWK must be public");
			}
			
			this.jwk = jwk;
			return this;
		}


		/**
		 * Sets the X.509 certificate URL ({@code x5u}) parameter.
		 *
		 * @param x5u The X.509 certificate URL parameter, {@code null}
		 *            if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertURL(final URI x5u) {

			this.x5u = x5u;
			return this;
		}


		/**
		 * Sets the X.509 certificate SHA-1 thumbprint ({@code x5t})
		 * parameter.
		 *
		 * @param x5t The X.509 certificate SHA-1 thumbprint parameter,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		@Deprecated
		public Builder x509CertThumbprint(final Base64URL x5t) {

			this.x5t = x5t;
			return this;
		}


		/**
		 * Sets the X.509 certificate SHA-256 thumbprint
		 * ({@code x5t#S256}) parameter.
		 *
		 * @param x5t256 The X.509 certificate SHA-256 thumbprint
		 *               parameter, {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertSHA256Thumbprint(final Base64URL x5t256) {

			this.x5t256 = x5t256;
			return this;
		}


		/**
		 * Sets the X.509 certificate chain parameter ({@code x5c})
		 * corresponding to the key used to sign the JWS object.
		 *
		 * @param x5c The X.509 certificate chain parameter,
		 *            {@code null} if not specified.
		 *
		 * @return This builder.
		 */
		public Builder x509CertChain(final List<Base64> x5c) {

			this.x5c = x5c;
			return this;
		}


		/**
		 * Sets the key ID ({@code kid}) parameter.
		 *
		 * @param kid The key ID parameter, {@code null} if not
		 *            specified.
		 *
		 * @return This builder.
		 */
		public Builder keyID(final String kid) {

			this.kid = kid;
			return this;
		}
		
		
		/**
		 * Sets the Base64URL encode payload ({@code b64}) parameter.
		 *
		 * @param b64 {@code true} to Base64URL encode the payload
		 *            for standard JWS serialisation, {@code false} for
		 *            unencoded payload (RFC 7797).
		 *
		 * @return This builder.
		 */
		public Builder base64URLEncodePayload(final boolean b64) {
			
			this.b64 = b64;
			return this;
		}


		/**
		 * Sets a custom (non-registered) parameter.
		 *
		 * @param name  The name of the custom parameter. Must not
		 *              match a registered parameter name and must not
		 *              be {@code null}.
		 * @param value The value of the custom parameter, should map
		 *              to a valid JSON entity, {@code null} if not
		 *              specified.
		 *
		 * @return This builder.
		 *
		 * @throws IllegalArgumentException If the specified parameter
		 *                                  name matches a registered
		 *                                  parameter name.
		 */
		public Builder customParam(final String name, final Object value) {

			if (getRegisteredParameterNames().contains(name)) {
				throw new IllegalArgumentException("The parameter name \"" + name + "\" matches a registered name");
			}

			if (customParams == null) {
				customParams = new HashMap<>();
			}

			customParams.put(name, value);

			return this;
		}


		/**
		 * Sets the custom (non-registered) parameters. The values must
		 * be serialisable to a JSON entity, otherwise will be ignored.
		 *
		 * @param customParameters The custom parameters, empty map or
		 *                         {@code null} if none.
		 *
		 * @return This builder.
		 */
		public Builder customParams(final Map<String, Object> customParameters) {

			this.customParams = customParameters;
			return this;
		}


		/**
		 * Sets the parsed Base64URL.
		 *
		 * @param base64URL The parsed Base64URL, {@code null} if the
		 *                  header is created from scratch.
		 *
		 * @return This builder.
		 */
		public Builder parsedBase64URL(final Base64URL base64URL) {

			this.parsedBase64URL = base64URL;
			return this;
		}


		/**
		 * Builds a new JWS header.
		 *
		 * @return The JWS header.
		 */
		public JWSHeader build() {

			return new JWSHeader(
				alg, typ, cty, crit,
				jku, jwk, x5u, x5t, x5t256, x5c, kid, b64,
				customParams, parsedBase64URL);
		}
	}
	
	
	/**
	 * Base64URL encoding of the payload, {@code true} for standard JWS
	 * serialisation, {@code false} for unencoded payload (RFC 7797).
	 */
	private final boolean b64;


	/**
	 * Creates a new minimal JSON Web Signature (JWS) header.
	 *
	 * <p>Note: Use {@link PlainHeader} to create a header with algorithm
	 * {@link Algorithm#NONE none}.
	 *
	 * @param alg The JWS algorithm ({@code alg}) parameter. Must not be
	 *            "none" or {@code null}.
	 */
	public JWSHeader(final JWSAlgorithm alg) {

		this(alg, null, null, null, null, null, null, null, null, null, null, true,null, null);
	}


	/**
	 * Creates a new JSON Web Signature (JWS) header.
	 *
	 * <p>Note: Use {@link PlainHeader} to create a header with algorithm
	 * {@link Algorithm#NONE none}.
	 *
	 * @param alg             The JWS algorithm ({@code alg}) parameter.
	 *                        Must not be "none" or {@code null}.
	 * @param typ             The type ({@code typ}) parameter,
	 *                        {@code null} if not specified.
	 * @param cty             The content type ({@code cty}) parameter,
	 *                        {@code null} if not specified.
	 * @param crit            The names of the critical header
	 *                        ({@code crit}) parameters, empty set or
	 *                        {@code null} if none.
	 * @param jku             The JSON Web Key (JWK) Set URL ({@code jku})
	 *                        parameter, {@code null} if not specified.
	 * @param jwk             The X.509 certificate URL ({@code jwk})
	 *                        parameter, {@code null} if not specified.
	 * @param x5u             The X.509 certificate URL parameter
	 *                        ({@code x5u}), {@code null} if not specified.
	 * @param x5t             The X.509 certificate SHA-1 thumbprint
	 *                        ({@code x5t}) parameter, {@code null} if not
	 *                        specified.
	 * @param x5t256          The X.509 certificate SHA-256 thumbprint
	 *                        ({@code x5t#S256}) parameter, {@code null} if
	 *                        not specified.
	 * @param x5c             The X.509 certificate chain ({@code x5c})
	 *                        parameter, {@code null} if not specified.
	 * @param kid             The key ID ({@code kid}) parameter,
	 *                        {@code null} if not specified.
	 * @param customParams    The custom parameters, empty map or
	 *                        {@code null} if none.
	 * @param parsedBase64URL The parsed Base64URL, {@code null} if the
	 *                        header is created from scratch.
	 */
	@Deprecated
	public JWSHeader(final JWSAlgorithm alg,
			 final JOSEObjectType typ,
			 final String cty,
			 final Set<String> crit,
			 final URI jku,
			 final JWK jwk,
			 final URI x5u,
			 final Base64URL x5t,
			 final Base64URL x5t256,
			 final List<Base64> x5c,
			 final String kid,
			 final Map<String,Object> customParams,
			 final Base64URL parsedBase64URL) {

		this(alg, typ, cty, crit, jku, jwk, x5u, x5t, x5t256, x5c, kid, true, customParams, parsedBase64URL);
	}


	/**
	 * Creates a new JSON Web Signature (JWS) header.
	 *
	 * <p>Note: Use {@link PlainHeader} to create a header with algorithm
	 * {@link Algorithm#NONE none}.
	 *
	 * @param alg             The JWS algorithm ({@code alg}) parameter.
	 *                        Must not be "none" or {@code null}.
	 * @param typ             The type ({@code typ}) parameter,
	 *                        {@code null} if not specified.
	 * @param cty             The content type ({@code cty}) parameter,
	 *                        {@code null} if not specified.
	 * @param crit            The names of the critical header
	 *                        ({@code crit}) parameters, empty set or
	 *                        {@code null} if none.
	 * @param jku             The JSON Web Key (JWK) Set URL ({@code jku})
	 *                        parameter, {@code null} if not specified.
	 * @param jwk             The X.509 certificate URL ({@code jwk})
	 *                        parameter, {@code null} if not specified.
	 * @param x5u             The X.509 certificate URL parameter
	 *                        ({@code x5u}), {@code null} if not specified.
	 * @param x5t             The X.509 certificate SHA-1 thumbprint
	 *                        ({@code x5t}) parameter, {@code null} if not
	 *                        specified.
	 * @param x5t256          The X.509 certificate SHA-256 thumbprint
	 *                        ({@code x5t#S256}) parameter, {@code null} if
	 *                        not specified.
	 * @param x5c             The X.509 certificate chain ({@code x5c})
	 *                        parameter, {@code null} if not specified.
	 * @param kid             The key ID ({@code kid}) parameter,
	 *                        {@code null} if not specified.
	 * @param b64             {@code true} to Base64URL encode the payload
	 *                        for standard JWS serialisation, {@code false}
	 *                        for unencoded payload (RFC 7797).
	 * @param customParams    The custom parameters, empty map or
	 *                        {@code null} if none.
	 * @param parsedBase64URL The parsed Base64URL, {@code null} if the
	 *                        header is created from scratch.
	 */
	public JWSHeader(final JWSAlgorithm alg,
			 final JOSEObjectType typ,
			 final String cty,
			 final Set<String> crit,
			 final URI jku,
			 final JWK jwk,
			 final URI x5u,
			 final Base64URL x5t,
			 final Base64URL x5t256,
			 final List<Base64> x5c,
			 final String kid,
			 final boolean b64,
			 final Map<String,Object> customParams,
			 final Base64URL parsedBase64URL) {

		super(alg, typ, cty, crit, jku, jwk, x5u, x5t, x5t256, x5c, kid, customParams, parsedBase64URL);

		if (alg.getName().equals(Algorithm.NONE.getName())) {
			throw new IllegalArgumentException("The JWS algorithm \"alg\" cannot be \"none\"");
		}
		
		this.b64 = b64;
	}


	/**
	 * Deep copy constructor.
	 *
	 * @param jwsHeader The JWS header to copy. Must not be {@code null}.
	 */
	public JWSHeader(final JWSHeader jwsHeader) {

		this(
			jwsHeader.getAlgorithm(),
			jwsHeader.getType(),
			jwsHeader.getContentType(),
			jwsHeader.getCriticalParams(),
			jwsHeader.getJWKURL(),
			jwsHeader.getJWK(),
			jwsHeader.getX509CertURL(),
			jwsHeader.getX509CertThumbprint(),
			jwsHeader.getX509CertSHA256Thumbprint(),
			jwsHeader.getX509CertChain(),
			jwsHeader.getKeyID(),
			jwsHeader.isBase64URLEncodePayload(),
			jwsHeader.getCustomParams(),
			jwsHeader.getParsedBase64URL()
		);
	}


	/**
	 * Gets the registered parameter names for JWS headers.
	 *
	 * @return The registered parameter names, as an unmodifiable set.
	 */
	public static Set<String> getRegisteredParameterNames() {

		return REGISTERED_PARAMETER_NAMES;
	}


	/**
	 * Gets the algorithm ({@code alg}) parameter.
	 *
	 * @return The algorithm parameter.
	 */
	@Override
	public JWSAlgorithm getAlgorithm() {

		return (JWSAlgorithm)super.getAlgorithm();
	}
	
	
	/**
	 * Returns the Base64URL-encode payload ({@code b64}) parameter.
	 *
	 * @return {@code true} to Base64URL encode the payload for standard
	 *         JWS serialisation, {@code false} for unencoded payload (RFC
	 *         7797).
	 */
	public boolean isBase64URLEncodePayload() {
		
		return b64;
	}
	
	
	@Override
	public Set<String> getIncludedParams() {
		Set<String> includedParams = super.getIncludedParams();
		if (! isBase64URLEncodePayload()) {
			includedParams.add(HeaderParameterNames.BASE64_URL_ENCODE_PAYLOAD);
		}
		return includedParams;
	}
	
	
	@Override
	public Map<String, Object> toJSONObject() {
		Map<String, Object> o = super.toJSONObject();
		if (! isBase64URLEncodePayload()) {
			o.put(HeaderParameterNames.BASE64_URL_ENCODE_PAYLOAD, false);
		}
		return o;
	}
	
	
	/**
	 * Parses a JWS header from the specified JSON object.
	 *
	 * @param jsonObject The JSON object to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The JWS header.
	 *
	 * @throws ParseException If the specified JSON object doesn't
	 *                        represent a valid JWS header.
	 */
	public static JWSHeader parse(final Map<String, Object> jsonObject)
		throws ParseException {

		return parse(jsonObject, null);
	}


	/**
	 * Parses a JWS header from the specified JSON object.
	 *
	 * @param jsonObject      The JSON object to parse. Must not be
	 *                        {@code null}.
	 * @param parsedBase64URL The original parsed Base64URL, {@code null}
	 *                        if not applicable.
	 *
	 * @return The JWS header.
	 *
	 * @throws ParseException If the specified JSON object doesn't 
	 *                        represent a valid JWS header.
	 */
	public static JWSHeader parse(final Map<String, Object> jsonObject,
				      final Base64URL parsedBase64URL)
		throws ParseException {

		// Get the "alg" parameter
		Algorithm alg = Header.parseAlgorithm(jsonObject);

		if (! (alg instanceof JWSAlgorithm)) {
			throw new ParseException("Not a JWS header", 0);
		}

		JWSHeader.Builder header = new Builder((JWSAlgorithm)alg).parsedBase64URL(parsedBase64URL);

		// Parse optional + custom parameters
		for (final String name: jsonObject.keySet()) {
			
			if(HeaderParameterNames.ALGORITHM.equals(name)) {
				// skip
			} else if(HeaderParameterNames.TYPE.equals(name)) {
				String typValue = JSONObjectUtils.getString(jsonObject, name);
				if (typValue != null) {
					header = header.type(new JOSEObjectType(typValue));
				}
			} else if(HeaderParameterNames.CONTENT_TYPE.equals(name)) {
				header = header.contentType(JSONObjectUtils.getString(jsonObject, name));
			} else if(HeaderParameterNames.CRITICAL.equals(name)) {
				List<String> critValues = JSONObjectUtils.getStringList(jsonObject, name);
				if (critValues != null) {
					header = header.criticalParams(new HashSet<>(critValues));
				}
			} else if(HeaderParameterNames.JWK_SET_URL.equals(name)) {
				header = header.jwkURL(JSONObjectUtils.getURI(jsonObject, name));
			} else if(HeaderParameterNames.JWK.equals(name)) {
				header = header.jwk(CommonSEHeader.parsePublicJWK(JSONObjectUtils.getJSONObject(jsonObject, name)));
			} else if(HeaderParameterNames.X_509_CERT_URL.equals(name)) {
				header = header.x509CertURL(JSONObjectUtils.getURI(jsonObject, name));
			} else if(HeaderParameterNames.X_509_CERT_SHA_1_THUMBPRINT.equals(name)) {
				header = header.x509CertThumbprint(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.X_509_CERT_SHA_256_THUMBPRINT.equals(name)) {
				header = header.x509CertSHA256Thumbprint(Base64URL.from(JSONObjectUtils.getString(jsonObject, name)));
			} else if(HeaderParameterNames.X_509_CERT_CHAIN.equals(name)) {
				header = header.x509CertChain(X509CertChainUtils.toBase64List(JSONObjectUtils.getJSONArray(jsonObject, name)));
			} else if(HeaderParameterNames.KEY_ID.equals(name)) {
				header = header.keyID(JSONObjectUtils.getString(jsonObject, name));
			} else if(HeaderParameterNames.BASE64_URL_ENCODE_PAYLOAD.equals(name)) {
				header = header.base64URLEncodePayload(JSONObjectUtils.getBoolean(jsonObject, name));
			} else {
				header = header.customParam(name, jsonObject.get(name));
			}
		}

		return header.build();
	}


	/**
	 * Parses a JWS header from the specified JSON object string.
	 *
	 * @param jsonString The JSON string to parse. Must not be
	 *                   {@code null}.
	 *
	 * @return The JWS header.
	 *
	 * @throws ParseException If the specified JSON object string doesn't
	 *                        represent a valid JWS header.
	 */
	public static JWSHeader parse(final String jsonString)
		throws ParseException {

		return parse(jsonString, null);
	}


	/**
	 * Parses a JWS header from the specified JSON object string.
	 *
	 * @param jsonString      The JSON string to parse. Must not be
	 *                        {@code null}.
	 * @param parsedBase64URL The original parsed Base64URL, {@code null}
	 *                        if not applicable.
	 *
	 * @return The JWS header.
	 *
	 * @throws ParseException If the specified JSON object string doesn't 
	 *                        represent a valid JWS header.
	 */
	public static JWSHeader parse(final String jsonString,
				      final Base64URL parsedBase64URL)
		throws ParseException {

		return parse(JSONObjectUtils.parse(jsonString, MAX_HEADER_STRING_LENGTH), parsedBase64URL);
	}


	/**
	 * Parses a JWS header from the specified Base64URL.
	 *
	 * @param base64URL The Base64URL to parse. Must not be {@code null}.
	 *
	 * @return The JWS header.
	 *
	 * @throws ParseException If the specified Base64URL doesn't represent
	 *                        a valid JWS header.
	 */
	public static JWSHeader parse(final Base64URL base64URL)
		throws ParseException {

		return parse(base64URL.decodeToString(), base64URL);
	}
}
