package com.shop.web;

import java.io.IOException;
import java.sql.SQLException;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.shop.service.Accounts;
import com.shop.service.Db;

// Pagina non collegata da nessun link: ZAP non la visita
public class AdminServlet extends HttpServlet {

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String user = req.getParameter("user");
        try {
            new Accounts(Db.get()).audit(user);
            resp.getWriter().println("Audit written for " + user);
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
