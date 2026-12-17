/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.catalina.servlets;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.HashMap;
import java.util.Map;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.ExpandWar;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.compat.JrePlatform;

/*
 * When enableCmdLineArguments is true, the CGI servlet generates command line
 * arguments for the CGI script from the query string. Java's handling of
 * command line arguments on Windows allows a crafted argument to inject
 * additional commands (CVE-2019-0232) so the encoded and decoded form of each
 * argument must be checked against the configured patterns and the request
 * rejected if either does not match.
 */
public class TestCGIServletCmdLineArguments extends TomcatBaseTest {

    private static final String SCRIPT_NAME = "args.sh";
    private static final String CGI_MARKER = "CGI-EXECUTED";
    // The default for cmdLineArgumentsDecoded on Windows
    private static final String WINDOWS_DECODED_PATTERN = "[a-zA-Z0-9\\Q-_.\\/:\\E]+";

    private static final String SCRIPT =
            "#!/bin/sh" + "\n" +
            "echo \"Content-Type: text/plain\"" + "\n" +
            "echo \"\"" + "\n" +
            "echo \"" + CGI_MARKER + "\"" + "\n" +
            "echo \"ARGS=[$*]\"" + "\n";

    private File tempDocBase;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        // The test uses a shell script
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);
        tempDocBase = Files.createTempDirectory(getTemporaryDirectory().toPath(), "cgi").toFile();
        File cgiDir = new File(tempDocBase, "WEB-INF/cgi");
        Assert.assertTrue(cgiDir.mkdirs());
        File script = new File(cgiDir, SCRIPT_NAME);
        Files.write(script.toPath(), SCRIPT.getBytes(StandardCharsets.ISO_8859_1));
    }


    @Override
    public void tearDown() throws Exception {
        try {
            super.tearDown();
        } finally {
            if (tempDocBase != null) {
                ExpandWar.deleteDir(tempDocBase, false);
            }
        }
    }


    /*
     * The decoded argument contains the '&' used to chain a further command on
     * Windows. It must be rejected rather than passed to the script.
     */
    @Test
    public void testDecodedArgumentInjectionIsRejected() throws Exception {
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", WINDOWS_DECODED_PATTERN);
        startCgiServlet(params);

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME +
                "?foo+%26calc.exe", body, null);

        String response = toString(body);
        Assert.assertEquals(response, 404, rc);
        Assert.assertFalse(response, response.contains(CGI_MARKER));
    }


    /*
     * Quotes are not permitted in the decoded form either as they change how
     * Windows splits the command line.
     */
    @Test
    public void testDecodedArgumentQuoteIsRejected() throws Exception {
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", WINDOWS_DECODED_PATTERN);
        startCgiServlet(params);

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME +
                "?%22foo%22", body, null);

        String response = toString(body);
        Assert.assertEquals(response, 404, rc);
        Assert.assertFalse(response, response.contains(CGI_MARKER));
    }


    /*
     * Arguments that match the decoded pattern are still passed to the script.
     */
    @Test
    public void testDecodedArgumentAllowed() throws Exception {
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsDecoded", WINDOWS_DECODED_PATTERN);
        startCgiServlet(params);

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME +
                "?foo+bar", body, null);

        String response = toString(body);
        Assert.assertEquals(response, 200, rc);
        Assert.assertTrue(response, response.contains(CGI_MARKER));
        Assert.assertTrue(response, response.contains("ARGS=[foo bar]"));
    }


    /*
     * The encoded form of each argument is checked against
     * cmdLineArgumentsEncoded.
     */
    @Test
    public void testEncodedArgumentIsRejected() throws Exception {
        Map<String,String> params = new HashMap<>();
        params.put("enableCmdLineArguments", "true");
        params.put("cmdLineArgumentsEncoded", "[a-z]+");
        startCgiServlet(params);

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME +
                "?foo+BAR", body, null);

        String response = toString(body);
        Assert.assertEquals(response, 404, rc);
        Assert.assertFalse(response, response.contains(CGI_MARKER));
    }


    /*
     * Command line arguments are disabled by default.
     */
    @Test
    public void testCmdLineArgumentsDisabledByDefault() throws Exception {
        startCgiServlet(new HashMap<String,String>());

        ByteChunk body = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/cgi/" + SCRIPT_NAME +
                "?foo+%26calc.exe", body, null);

        String response = toString(body);
        Assert.assertEquals(response, 200, rc);
        Assert.assertTrue(response, response.contains(CGI_MARKER));
        Assert.assertTrue(response, response.contains("ARGS=[]"));
    }


    private void startCgiServlet(Map<String,String> initParameters) throws Exception {
        Tomcat tomcat = getTomcatInstance();
        Context ctxt = tomcat.addContext("", tempDocBase.getAbsolutePath());
        // The CGI servlet is a restricted servlet
        ctxt.setPrivileged(true);

        Wrapper w = Tomcat.addServlet(ctxt, "cgi", CGIServlet.class.getName());
        w.addInitParameter("cgiPathPrefix", "WEB-INF/cgi");
        w.addInitParameter("executable", "/bin/sh");
        for (Map.Entry<String,String> entry : initParameters.entrySet()) {
            w.addInitParameter(entry.getKey(), entry.getValue());
        }
        w.setLoadOnStartup(1);
        ctxt.addServletMappingDecoded("/cgi/*", "cgi");

        tomcat.start();
    }


    private static String toString(ByteChunk bc) {
        return new String(bc.getBytes(), bc.getStart(), bc.getLength(), StandardCharsets.ISO_8859_1);
    }
}
