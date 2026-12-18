package com.shop.web;

import java.io.IOException;
import java.sql.SQLException;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import com.shop.service.Accounts;
import com.shop.service.Db;

public class LoginServlet extends HttpServlet {

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        String user = req.getParameter("user");
        String pass = req.getParameter("pass");
        try {
            String role = new Accounts(Db.get()).login(user, pass);
            if (role == null) {
                resp.sendError(401);
                return;
            }
            // Trust boundary: il nome scelto dal client entra nella sessione
            req.getSession().setAttribute("user", user);
            resp.sendRedirect("index.html");
        } catch (SQLException e) {
            throw new ServletException(e);
        }
    }
}
